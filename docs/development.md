# Development Standards

The first-version P2.7 plan is complete at **24/24**, and the public
independent external-caller plan is complete at **13/13**. Hosted
qualification run `35203241121` produced an accepted report, receipt,
seven-file archive, and bounded `qualified` disposition for the exact recorded
coding/shell scope. Core CI run `35204434771` passed after documentation
closure.

These results do not relax the engineering rules below. Every future behavior,
Contract, security, deployment, or compatibility change must pass its own
named gates and must preserve the distinction between component evidence,
Conformance evidence, external-caller qualification, and production readiness.

## Prelaunch changes

The user's2026-10-21 direction removes the need to preserve compatibility with
historical code before launch. Use one current implementation that satisfies
functionality, performance and completeness; do not keep redundant legacy
branches or adapters solely for old revisions. Preserve original evidence and
apply the existing security, trust, independent-review and validation rules.
Changes to locked Contracts or named gates still follow their defined review
and validation process. This policy does not make an old receipt qualify a
new implementation.

## Toolchain and commands

Use the Go version declared in `go.mod`. Docker is optional for ordinary unit
tests and required for the tagged Docker integration test.

For this recovered Phase 6 workspace, development tools are managed through
mise and image builds through Docker; do not install ad hoc host toolchains.
Use `mise exec go@1.26.8 -- ...` for ordinary repository work. The user-approved
Control trust-v4 local ARM64 candidate recipe requires Go 1.27.5. The
[new Coding candidate](plan/product-v1-phase-6-coding-image-candidate.md) and the
separately approved [private Vault diagnostic candidate](plan/product-v1-phase-6-vault-build-inputs.md)
may use Go1.26.9. The Vault exception also fixes root x/net at v0.60.0; it does
not change the repository toolchain or approve Vault execution. Explicit
`mise install` does not activate a
global version; leave global PATH, shell config and historical image locks
unchanged. Historical receipts may name the earlier private extraction paths;
they are historical evidence, not current executable locations.

For Conformance Runner tests (including the full suite), clear mise's injected
`GOROOT` in the child process: the Runner intentionally resolves the build's
own Go root and rejects an explicit override. Keep the managed Go on PATH and
do not weaken the Runner or change shell/global configuration:

```sh
(
  umask 022
  mise exec go@1.26.8 -- env -u GOROOT go test -race -shuffle=on -count=1 ./...
)
mise exec go@1.26.8 -- env -u GOROOT go vet ./...
```

The subshell keeps the test fixture umask local. Permission-rejection tests
deliberately create group/world-readable fixture files and must observe those
requested modes. A private evidence wrapper may use umask 077 for its logs, but
must set the test child to 022; inheriting 077 silently turns unsafe fixtures
into private files and invalidates those negative cases. Keep the original
permission checks and assertions intact, and preserve private evidence modes.

Apple Container is an optional application-packaging test environment. On a
supported Apple silicon host, run `./scripts/apple-container-smoke.sh` to build
the repository Dockerfile and exercise the local health/create/list path with
the in-memory fake runtime. See [`apple-container.md`](apple-container.md) for
kernel setup and the exact non-production evidence boundary. This is distinct
from a Provider runtime driver or Docker-backed capability test.

Run `./scripts/docker-smoke.sh` for the equivalent restricted Docker application
path. Run `./scripts/kubernetes-smoke.sh` for offline Kustomize/security checks;
set `SANDBOX_RUNTIME_KUBERNETES_LIVE=1` only after the selected image is
available on every node of the current test cluster. These application smoke
tests use the fake runtime and are not substitutes for Provider, backend, or
deployment qualification gates. See [`deployment.md`](deployment.md).

When Docker Desktop is unavailable, a Lima Docker VM may supply the daemon and
mise may supply the exact Go version. If that VM deliberately has no host
mounts, tests that create Docker bind mounts must execute inside the guest so
their generated paths exist in the daemon's filesystem; pointing a macOS test
process at the mountless guest socket is an invalid topology for those tests.
Such a VM remains local component infrastructure unless its mutable bootstrap
and artifact provenance are separately pinned.

```bash
go test -race -shuffle=on -count=1 ./...
go vet ./...
go run ./cmd/verify-product-contract -source-root .
go test -race -v -tags=phase3gate -count=1 -run '^TestStandalonePhase3ReleaseGate$' ./productphase3gate
go run ./cmd/verify-product-phase3-evidence -manifest docs/audits/product-phase-3-standalone-evidence.json
go test -v -count=1 -tags=phase4browsergate ./productphase4gate
go run ./cmd/verify-product-phase4-evidence -manifest docs/audits/product-phase-4-browser-evidence.json
PRODUCT_PHASE5_EVIDENCE_OUTPUT="$PWD/docs/audits" go test -race -tags=phase5desktopgate -run '^TestProductPhase5DesktopReleaseGate$' -count=1 -v ./productphase5gate
go run ./cmd/verify-product-phase5-evidence -manifest docs/audits/product-phase-5-desktop-evidence.json
SANDBOX_RUNTIME_DOCKER_INTEGRATION=1 go test -tags=integration -count=1 ./driver/docker ./provider/lifecycle/driver/docker
SANDBOX_RUNTIME_BROWSER_ADAPTER_INTEGRATION=1 go test -tags=integration -count=1 ./provider/browser/driver/docker
SANDBOX_RUNTIME_BROWSER_PROVENANCE_INTEGRATION=1 go test -tags=integration -count=1 ./provider/browser/provenance/ghcli
SANDBOX_RUNTIME_BROWSER_NETWORK_INTEGRATION=1 SANDBOX_RUNTIME_BROWSER_GATEWAY_IMAGE=sha256:<local-gateway-image-id> SANDBOX_RUNTIME_BROWSER_FIXTURE_IMAGE=sha256:<local-fixture-image-id> go test -tags=integration -count=1 -run '^TestBrowserRestrictedEgressIntegration$' ./provider/browser/driver/docker
SANDBOX_RUNTIME_ACTION_HISTORY_POSTGRES_ADMIN_URL=postgres://<migration-owner>@127.0.0.1/witness SANDBOX_RUNTIME_ACTION_HISTORY_POSTGRES_URL=postgres://<runtime-role>@127.0.0.1/witness SANDBOX_RUNTIME_ACTION_HISTORY_POSTGRES_DENIED_URL=postgres://<denied-role>@127.0.0.1/witness SANDBOX_RUNTIME_SHARED_CAPACITY_REDIS_URL=redis://127.0.0.1:6379/0 go test -tags=integration -race -shuffle=on -count=1 ./gateway/capacity/redis
go run ./cmd/verify-contract -source-root .
go run ./cmd/verify-qualification-profile -source-root .
go test -count=1 ./cmd/verify-qualification-report ./internal/evidencefiles ./internal/qualificationreport
runner_dir="$(mktemp -d)"
go build -buildvcs=true -o "$runner_dir/run-conformance" ./cmd/run-conformance
"$runner_dir/run-conformance" -source-root . -race -shuffle
```

For the PostgreSQL witness integration, apply the schema with the migration
owner first. The runtime URL must use a distinct role with only the grants in
`gateway/capacity/redis/migrations/README.md`; it must not have direct or
inherited `INSERT` or be able to assume the one-shot provisioning role. The
admin URL is used only to provision and clean up exact test-owned rows, not
as a runtime connection. Use a disposable database and a separate disposable
Redis-compatible server for this tagged test.
To exercise the test-owned runtime-role grant/revoke and inherited-membership
drift cases, use only a disposable witness database with the separate one-shot
`sandbox_witness_provisioner` role and set
`SANDBOX_RUNTIME_ACTION_HISTORY_MUTABLE_ROLE_TEST=1`. With the same admin and
runtime URLs, run `go test -tags=integration -race -shuffle=on -count=1
./internal/phase6egress ./gateway/capacity/redis`. These tests restore the
exact test-owned grants and must not be aimed at a shared operational role.

Format changed Go files with `gofmt`. Do not weaken or skip a gate to make a
change pass. Record an unavailable integration environment separately from a
code failure.

The Product Phase 3 tagged gate requires Docker. It creates and removes one
exact disposable PostgreSQL container and starts four child OS processes from
the tagged test executable. Its checked-in manifest is historical evidence for
the recorded source revision; a new run does not overwrite it automatically.
Validate a newly selected manifest independently before updating the audit.

The local Suite command requires a clean checkout and a clean VCS-built Runner.
It reads the Runner revision and Go version from `debug.ReadBuildInfo`, rejects
missing revision data and `vcs.modified=true`, and tests a bounded read-only
`git archive` of that exact revision rather than mutable worktree source. `go
run ./cmd/run-conformance` lacks the required VCS settings under Go 1.26.5 and
correctly fails.

The qualification-profile verifier separately checks the P2.7a coding/shell
definition's repository trust anchors, closed schema, semantic invariants, and
exact historical Provider Contract projection selected by
`qualification/external-caller-coding-shell-v1/contract.lock.json`. That
retained lock is verified from its immutable Git revision and must not be
replaced by the current Provider lock or used for a new compatibility claim.
Its success proves only that the historical profile definition is locked; it
does not validate a qualification report or claim that an external caller
executed or passed the profile. P2.7b separately locks the
closed report schema at
`sha256:9e9d75c021534d1b0ad49ad230031bad8cc578c163ac7f5626471899b0991c7c`
and the validator semantics at
`sha256:dd15969eb171575db0dd3883701c1f788ed338bdffcbec343a6455b00ed2c227`,
and tests the evidence-root, report validator, and command components. CI runs
those component tests but does not fabricate an external qualification run.
P2.7c.1 locks the adapter protocol schema at
`sha256:7948265be2f90f8c695c62340ab57f451b0771c104e9505d01d778063fca23a6`
and operational semantics at
`sha256:5e0521ff6df2451384c717fd62c0335d3e726164f7488ac191430b263affe82c`.
Its startup/process-supervisor/validator/receipt authority binding is complete;
all qualification Schema compilers use one ECMA-262 regexp engine and reject
ASCII controls without POSIX-only classes. Invocation paths/endpoints use closed
canonical profiles. The definition requires digest-bound preflight commitment
before the supervisor or harness acquires or generates credential or
forbidden-correlation material, plus cross-phase byte identity; c3.1-.7 now
enforce the local supervisor boundary while operator-upstream non-derivation
remains trusted.
Non-error output invocation IDs and phases now bind to the single validated
inbound invocation, including scenario case-ID phase prefixes. Protocol-error
branches now distinguish unbound `invalid_invocation` from
bound post-acceptance failures. Monotonic anchors share the run execution
deadline across both phases, clip case budgets, forbid resets, and separate the
bounded failure-termination context. P2.7c.2a adds the pure strict codec: the
invocation ceiling counts all bytes through EOF; an output record ceiling
excludes its LF delimiter; the stdout ceiling includes delimiters plus invalid
or truncated bytes. It rejects invalid UTF-8, duplicate members, invalid
surrogate escapes, multiple JSON values, Schema/unknown-field violations,
wrong-direction messages, and startup authority mismatches using sanitized
terminal error kinds. P2.7c.2b.1 additionally compiles the closed transcript
projection Schema at
`sha256:d2eb229f55528df8ba68426cc5b7da9d1bd6a78a412707d656b77c1effeff293`
and checks the exact state-transition authority, including terminal, EOF, and
clean-exit completion. P2.7c.2b.2 implements its startup-only prefix: consume
one validated sequence-zero startup record before granting one invocation-input
authorization, with stable first-failure absorption. Runtime invocation
acceptance is extended by P2.7c.2b.3: one authorized and validated invocation
is recorded, then only the next unskipped sequence-one acceptance from the same
Codec/stdout stream with matching ID and phase is accepted. Package-private raw
document digests and revalidation reject mutated decoded envelopes; the state
retains only a sanitized invocation reference. P2.7c.2b.4 reads the exact case
order from the verified profile and enforces same-case
`scenario_started`/`completed` pairing plus start-free `not_executed` results,
with contiguous stream and byte binding through the final phase case.
P2.7c.2b.5 enforces one normal/error terminal, completion/disposition
consistency, no output after terminal, stdout EOF, and a supplied clean-exit
event after EOF. It performs no process wait. c3.4 exclusively decodes the
actual child's first stdout record through that same state machine, exposes
only a defensive structured startup identity, and reclaims the process on
invalid/absent startup or cancellation. c3.5 validates invocation locations and
descriptor requirements before concurrently writing bounded stdin/credential
streams and closing all input fds for EOF. It wipes its private payload copies,
records only bounded counts, and reclaims ambiguous delivery. Deadlines,
post-invocation drainage, exit observation, and sanitized transcript binding
are implemented by c3.6-.7. Real Darwin/arm64 and Linux/arm64 helpers cover the
complete two-phase local path. The configured CI matrix reruns the package on
Ubuntu and macOS, but release/payload provenance, independent observation, and
external-caller qualification remain separate evidence gates.

The d7 assembly API accepts no caller-built report document. It consumes the
one-shot sanitized d1-d6 snapshot and only the closed transcript projection,
20 ordered supervisor timings, 29 ordered caller assertions, and five ordered
trusted-input subject digests. `RootAssembler` requires an already-created
empty evidence directory, publishes the five locked payload names and
`report.json` exclusively at `0600` through the pinned directory descriptor,
then closes that writer before `Verify` becomes the only in-process writer for
`receipt.json`. Report state, counters, cleanup satisfaction, identity
completeness, reasons, and outcome are derived. The runtime commitment is
cross-bound through report, payloads, and receipt. Local synthetic tests are
component evidence; e1 still requires separately supplied immutable caller and
adapter provenance.

Verify them with:

```bash
go run ./cmd/verify-qualification-adapter-protocol -source-root .
```

That command compiles the closed protocol and transcript projection schemas
against the locked report definitions, checks their trust anchors and
operational invariants, and validates bounded examples. It launches no process
and provides no external-caller
evidence. Adapter progress is caller-owner input; only a later harness combining
it with independent observers may derive the report's four-state outcome.

The validator semantics allows exactly five payload files:
`provider-observer.json`, `gateway-observer.json`,
`process-supervisor.json`, `resource-inspector.json`, and
`trusted-inputs.json`. `passed` and `failed` require all five and complete
payload-backed identity. `incomplete` and `not_executed` may retain a strict
subset and use only the schema's explicitly nullable identity fields; every
present payload and non-null identity must still validate and cross-bind.
An executed scenario with missing required evidence and no observed mismatch is
`incomplete`; a proved mismatch remains `failed`. If mutation evidence exists
without `resource-inspector.json`, retain the cleanup obligation, clear all
inspector-owned positive evidence, use zero teardown attempts, and record
cleanup as `unknown` or `incomplete`.
The Provider observer also binds the report's fixed sandbox-resource projection
to the observed `create-sandbox` interaction. The projection is absent exactly
when that interaction is absent and otherwise must equal the locked profile.
It records observed create-request values; it is not evidence that the runtime
allocated or enforced those limits. If the process-supervisor payload is absent,
all scenarios must be `not_executed` and execution, cleanup, scenario, and shell
continuity timings remain absent. If it is present, its complete run and
scenario timing projections must bind the report, even when the run is not a
pass.

Validate a supplied evidence root only after it contains the external
operator's complete sanitized `report.json` and payload files:

```bash
go run ./cmd/verify-qualification-report \
  -source-root . \
  -evidence-root /absolute/path/to/evidence
```

Before invoking the validator, the qualification operator must stop every
producer and grant the validator exclusive write access to the evidence root
until `Verify` returns. No producer or other process with the same UID may
write, rename, link, or remove entries during that interval. Directory-FD,
no-follow, identity, digest, and inventory rechecks detect named races and fail
closed; they do not establish integrity against an attacker that retains
continuous write access. Only after a successful return may the external
operator package the complete root, including `receipt.json`, and record the
archive digest in its separate artifact envelope.

The validator rejects an existing `receipt.json`; on success it creates that
file without overwriting another result. On Darwin and Linux, the root is held
as one fixed directory descriptor; traversal and reads use descriptor-relative
`openat`/`fstatat` with no-follow checks, regular files must have one link, and
receipt publication is exclusive, no-follow, mode `0600`, synchronized, read
back, and identity-checked. Unsupported platforms fail closed rather than use a
weaker path implementation.
Use a healthy local filesystem for the evidence root. Cancellation is checked
at validator stage boundaries and immediately before commit, but Go context
cancellation cannot interrupt a synchronous filesystem syscall blocked in the
kernel. A deadline therefore does not guarantee timely return from a stuck FUSE
or network-filesystem operation.

Acceptance proves schema, semantic, inventory, size, path, and the defined
sanitization checks for the exact evidence root. The semantics-locked marker set
is checked against raw bytes, normalized JSON, and decoded JSON strings, but
still catches only known obvious material; it cannot prove discovery of every
unknown, encoded, or disguised secret. External ownership and source/release
statements remain trusted inputs. The semantics digest binds data rules, not the
validator binary, repository revision, build, compiler, operating system,
filesystem, or host toolchain; those execution inputs require separate trust or
provenance.
Validator acceptance is not by itself interoperability, Suite execution,
deployment, or production evidence.

Run the local runner with `GOROOT` unset. It rejects any explicit `GOROOT`, uses
the default `runtime.GOROOT()/bin/go`, and checks `go env GOVERSION` against the
build identity. It resolves Git once from the initial `PATH` to an absolute,
symlink-resolved, regular executable, reuses that path for Contract verification
and the runner-revision archive, and records Git's self-reported version. It
also clears Go path overrides, sets `GOWORK=off`, `GOENV=off`,
`GOTOOLCHAIN=local`, and an empty `GOFLAGS`, and passes `-mod=readonly`.

The host OS, filesystem, initial Git selection, and Go and Git executables are
trusted local inputs. Absolute-path, file-type, and self-reported version
checks prevent specific environment substitution and resolution drift; they
do not attest host-tool integrity. The runner prints this evidence boundary.
Every Contract case mapping declares an exact expected pass count. The `go test
-json` stream must show all matching tests as distinct, started, non-skipped
passes and the observed count must equal that declaration. Zero or unexpected
extra matches, a parent-only scaffold pass, skip, failure, malformed evidence,
or cancellation fails closed.

The separate remote discovery CLI also requires a clean VCS-built binary. Its
inputs are an HTTPS Provider origin, server CA, client CA, admitted client
certificate/key, denied client certificate/key rooted in the same client CA,
TLS server name, and expected Provider revision. Build it with:

```bash
go build -buildvcs=true -o "$runner_dir/run-remote-conformance" ./cmd/run-remote-conformance
```

Pass those inputs with `-target`, `-ca`, `-client-ca`, `-client-cert`,
`-client-key`, `-denied-client-cert`, `-denied-client-key`, `-server-name`, and
`-provider-revision`, respectively. See
[`compatibility/sandbox-runtime/README.md`](../compatibility/sandbox-runtime/README.md)
for the complete command and exact local/remote Suite identities. The remote
profile covers only six read-only discovery cases; it is not the local 71-case
Suite, protected or mutating remote conformance, independent-caller
interoperability, aggregate conformance, or production-readiness evidence. The
report sets `unsafe_method_probes_sent=true` only after a POST, PUT, PATCH, or
DELETE discovery-path probe is actually written; a written probe prevents a
zero-side-effect claim for an arbitrary non-conforming target.

The historical P2.6 release gate passed locally at implementation `3fe314a` and
E2E lock refresh `ae476fe`, including both clean VCS-built Runners, the root and
E2E race/shuffle and vet gates, Contract verification, parent-lock verification,
and all eight E2E `-check` commands. The later 53-case local authority passed as
a clean VCS-built Runner in core CI `35204434771`. The Phase 2 60-case authority
passes from a clean VCS-built, race-enabled, shuffled Runner at lock-selection
revision `3caf38c6bc0b62d2eeb2c1e1c4ed473fae5baab1`. Product Phase 5 Slice 1
selects the current 71-case Desktop-extended authority and requires the same
clean VCS-built, race-enabled, shuffled local Runner. No fresh remote Runner or
relabeled historical hosted result follows from either local release gate.
Keep those checks separate from external caller, deployment, and production
qualification.

## Package boundaries

- `server` and future `providerapi` packages own transport only.
- application services own lifecycle and coordination, without Gin or Docker
  types.
- repository and driver interfaces are ports; concrete implementations stay in
  their adapter packages.
- `driver/*` owns backend actions and observations, not public policy or durable
  platform truth.
- Provider wire DTOs must remain separate from `instance` models and backend
  engine types.
- optional capabilities such as exec, terminal, and snapshot use focused ports;
  do not grow one mandatory driver interface for unsupported features.

Dependencies point inward. Export the minimum surface and keep cross-package
calls on public contracts rather than implementation structs.

For Product persistence changes, run a disposable PostgreSQL instance and then:

```bash
SANDBOX_RUNTIME_PRODUCT_POSTGRES_URL=postgres://<user>:<password>@127.0.0.1:<port>/<database>?sslmode=disable \
  go test -tags=integration -race -shuffle=on -count=1 ./product/adapter/postgres
```

This is real-adapter component evidence. It does not establish database image
provenance, least-privilege deployment roles, backup/restore, HA, or production
readiness.

Phase 6 migration 14 adds immutable Product Browser v2 handoff-binding
metadata and an optional exact-row foreign key on connection grants. It does
not backfill historical v1 grants or authorize a missing row. The current
Product session pointer remains the only active-handoff selector. The
opt-in Store constructor prepares the secret selection before opening the
observation transaction and commits the immutable row with the ready/current
session pointer. The opt-in Browser v2 grant repository fixes that row on
issue and checks it on consume/watch. Browser v3 startup must require both
constructors; the historical grant repository is not a v3 fallback.

## Product package and import boundaries

The accepted Product architecture is being implemented through the fixed Phase
3 slices. Slice 1 adds only the Product domain/application port, PostgreSQL
adapter, import guard, and Contract verifier. Use these roots and directions:

- `productapi` owns Product HTTP/SSE transport and Product wire DTOs only;
- `product` owns Product domain/application policy and ports;
- `product/adapter/postgres`, `product/adapter/gateway`, and
  `product/adapter/provider` implement those ports;
- `guestagent` is a separate guest-side protocol and process boundary;
- existing `provider`, `providerapi`, `gateway`, `instance`, `driver`, and
  backend packages remain separate authorities.

Product application/domain packages must not import `provider`, `providerapi`,
`instance`, `driver`, backend adapters, or existing Gateway implementation
packages. `product/adapter/provider` may consume generated or neutral DTOs for
the locked Provider Contract and translate them into Product port values; it
must not import Provider repositories, services, command composition, private
references, or backend identities. All Product runtime operations cross the
protected Provider network Contract even when processes are co-deployed.

Product transport DTOs must be generated from or checked against
`product-contract/` and cannot reuse PostgreSQL rows, Product aggregates,
Provider DTOs, or driver structs. The first Product implementation change must
add a non-test Go import-boundary check before adding behavior. That guard now
runs in `internal/productboundary`; extend it whenever a new Product or Guest
Agent root is added. ADR 0042 owns the complete dependency decision; local
convenience is not an exception.

## Product Phase 4 Browser discipline

Follow the fixed order in
[`plan/product-v1-phase-4-browser.md`](plan/product-v1-phase-4-browser.md) and
the authority boundary in ADR 0049. The historical Provider "P4 Browser"
packages and evidence are not Product Phase 4 composition or release evidence.

Product Browser sessions must bind to a Product slot of kind `browser`; never
reuse `primary-code` or a Terminal handoff. The Product control lease,
Provider mutation fence, Browser connection generation, Gateway capacity
lease, and downstream action fence are independent authorities. Browser
outbox work uses a Browser-specific type and must not be leased by Terminal
workers.

Product Browser capability readiness may be derived only when the exact
Provider adapter, public automation/live Gateway, viewer/controller policy,
revocation, network isolation, recording mode, recovery, and cleanup graph is
ready. The Phase 4 release gate proves that graph only in its bounded
same-repository separate-process topology; it does not authorize production
advertisement or deployment claims. Missing clipboard, upload, download,
permission, recording, or egress policy denies the feature. A disconnected
client is not proof that the durable session or Provider allocation is closed.

For Slice 1-2 persistence changes, run the ordinary Product PostgreSQL command
above. Slice 2 additionally requires the concurrent idempotency and one-slot
tenant-quota cases. That result is real-adapter authority evidence only; it is
not Browser runtime, public data-plane, independent-process, deployment, or
production evidence.

Slice 3 Browser Provider tests must use a network server boundary and the
locked Provider DTOs. Require a fresh exact Browser-only capability snapshot
for every authorization/dispatch, restricted network plus an explicit egress
policy reference for sandbox create, and an opaque Browser handoff reference
for session observation. Run the tagged PostgreSQL package to prove Browser
and Terminal workers cannot lease each other's outbox work.

The final Phase 4 tagged gate requires Docker. It creates and removes exact
fresh PostgreSQL and Valkey containers, starts four child OS processes, and
uses fresh encrypted local recording storage. The checked-in evidence manifest
is historical evidence for its recorded source baseline; validate it with the
separate verifier before selecting it. Passing this gate is not deployment,
independent-caller, HA, hostile-multitenant, or production evidence.

## Product Phase 5 Desktop discipline

Follow the fixed order in
[`plan/product-v1-phase-5-desktop-development-unified-product.md`](plan/product-v1-phase-5-desktop-development-unified-product.md)
and ADR 0050. Desktop must not reuse Terminal or Browser slot profiles,
session profiles, outbox families, Provider routes, handoffs, runtime
repositories, or release evidence.

The Product Desktop slot shape is exactly `desktop` /
`sandbox-runtime-desktop-v1` / `sandbox.desktop@1.0.0` / `desktop-v1`. The
Product session shape is exactly `desktop` / `product-desktop.v1`. Keep both
application validation and PostgreSQL constraints aligned. A Product command
must commit state, operation, contiguous event, security audit, idempotency
result, and outbox intent atomically before external work.

Run the ordinary tagged Product PostgreSQL gate for every Desktop persistence
change. Preserve concurrent same-key idempotency, expected-version, Desktop
slot quota, and Desktop session quota cases; migration replay; terminal-state
absorption; cross-tenant nondisclosure; and fresh-Store reads. Desktop session
outbox types are `desktop_session.open` and `desktop_session.close`. Until the
later adapter slice provides a dedicated consumer, no existing worker may
lease them and capability advertisement remains empty.

Provider Desktop Slice 3 changes must preserve the separate `provider/desktop`
domain and coordination authority. Commit open intent before allocating;
persist the immutable allocation receipt before publishing an opaque handoff.
After a restart, an already-running or outcome-unknown open is observation
only: never blindly allocate again. Close and expiry durably revoke the source
handoff before external effects, then revoke, clean only the exact retained
allocation receipt, and observe absence. An outcome-unknown close may only
observe revocation and allocation state; it must not repeat cleanup. Keep
memory and atomic-file adapters behaviorally equivalent, retain operation
records after handoff expiry, reject stale fencing/generation/revision, and
map internal failures to safe transport errors.

The Slice 3 protected handlers are optional application injection only. Do not
compose them into production startup or advertise Desktop until the later
runtime, adapter, resolver, readiness, and release slices pass. Run focused
Desktop domain/application/repository/transport race-shuffle tests in addition
to the full repository race/shuffle and vet gates. Provider API or compatibility
changes also require the Provider Contract verifier.

The Slice 4 image/broker publication is locked by
`profiles/desktop/image.LockedPublication`. Manual run `35447651328` passes on
native amd64 and arm64/v8 GitHub-hosted runners, publishes exact immutable
index and platform manifests, and passes attestation plus independent
verification. A local cross-build is not a native architecture smoke, and a
checked-in workflow is not provenance evidence. Runtime adapters must select
only this fail-closed publication authority; any replacement requires a new
named publication and repository-authority update.

For Phase 6 local-candidate image/broker changes, keep
`profiles/desktop/image/phase6-local-candidate-manifest.json`, its Go
validator, the Dockerfile, build script, broker constants, integration policy,
and publication matrix aligned. Run the focused race/shuffle tests plus the
full repository gates. On each native architecture, run:

The current Desktop local candidate uses `desktop-phase6-local-candidate/v2`.
Its generated manifest is accompanied by a private `*.oci.tar` sidecar, which
binds the Docker store descriptor, actual selected platform manifest, raw OCI
config, ordered layers/diff IDs and exact source/build inputs. The historical
v1 reader is not current admission. The recorder requires a clean committed
source tree, refuses pre-existing output paths, and uses a stopped, exact
digest container; a cached candidate from a different source revision cannot
be relabeled as current evidence. These local records do not satisfy Slice 7
publication or production provenance.

```bash
SANDBOX_RUNTIME_DESKTOP_IMAGE_INTEGRATION=1 \
SANDBOX_RUNTIME_DESKTOP_PLATFORM=linux/arm64/v8 \
go test -v -tags=integration -count=1 \
  -run '^TestDesktopImageNativeIntegration$' ./profiles/desktop/image
```

Use `linux/amd64` on a native amd64 runner. Never substitute emulation, a
mutable tag, or an image config ID for the required native runtime and
published OCI manifest/index identities. The broker is private Unix-only
observation at this slice: adding input execution, media, public signaling,
authorization, or arbitrary process control requires its later owning slice.

Slice 5 runtime changes must keep `provider/desktop/driver`, `reference`,
`lifecycle`, `usage`, and application policy separate. The driver may persist
backend identity only in its private state. Every attach/reconnect must resolve
the durable opaque reference again; never retain a closure that bypasses
revocation, expiry, source-operation, receipt, or generation checks. Close and
expiry order is durable revoke, exact receipt cleanup, then absence
confirmation. Usage starts at successful handoff commit and stops at the
earliest revocation, endpoint/sandbox termination, or expiry.

Run the real private-broker adapter gate on a native Docker host:

```bash
SANDBOX_RUNTIME_DESKTOP_ADAPTER_INTEGRATION=1 \
go test -tags=integration -count=1 \
  -run '^TestDesktopBrokerTransportIntegration$' \
  ./provider/desktop/driver/docker
```

This gate uses `network=none` to isolate real image/broker/container behavior;
it is not restricted-egress deployment evidence. The production driver still
requires a fail-closed restricted-network provisioner. Do not weaken that port
or advertise Desktop because the transport-focused gate passes.

Slice 6 Product adapter changes must use `product/adapter/provider.NewDesktop`
and select only the current Desktop Contract revision/tree, the locked signed
image, one exact runtime profile, bounded resources, and an explicit
restricted-network policy. Do not change the legacy Product Provider lock to
retroactively relabel Phase 3 or Phase 4 evidence. Product slot generation is
the Product fence; `provider_bindings.provider_generation` is the independent
Provider expected generation.

Keep Desktop slot, lifecycle, session, expiry, and observation leases separate
from generic, Terminal, and Browser workers. Desktop close clears the Product
handoff and terminalizes the session while retaining the slot; never reuse the
Browser terminate-and-replace path. Dispatch close/expiry only with a retained
positive connection generation. Preserve accepted and outcome-unknown attempts
for observation after Store/client reconstruction.

For Product Desktop adapter or migration changes, run the focused adapter
tests, full repository gates, Contract/evidence verifiers, existing tagged
Docker lifecycle regression, and the real PostgreSQL gate:

```bash
SANDBOX_RUNTIME_PRODUCT_POSTGRES_URL=postgres://<user>:<password>@127.0.0.1:<port>/<database>?sslmode=disable \
  go test -tags=integration -race -shuffle=on -count=1 \
  ./product/adapter/postgres
```

This proves the Product network adapter and real Store boundary against the
test Provider peer. It is not production process composition, an independently
implemented Provider deployment, a public Desktop Gateway, or advertisement
evidence.

Slice 7 Product grant changes may authorize `view` and `control` only for an
exact ready `desktop` / `product-desktop.v1` session. Viewer grants have no
control lease or fence. Controller grants require the current actor-bound,
session-scoped lease and fence. Keep Desktop viewer/controller quotas separate
from Browser quotas and preserve the one-live-controller index for every
session family. Quota admission, expiry, consume, and continuous authority
must use PostgreSQL time and the complete retained binding tuple.

Public grant responses and security audit rows must not contain a Provider
handoff, endpoint, backend identity, connection ticket, or payload. A ticket is
stored only as its lookup digest plus authenticated ciphertext for exact
idempotent replay, and first consumption makes it unusable. Run the complete
tagged Product PostgreSQL race/shuffle gate above for every Desktop grant,
control, quota, audit, or migration change. This slice does not authorize a
public Desktop signaling/media/input handler; that begins in Slice 8.

Slice 8 Desktop data-plane changes must keep a distinct Desktop signaling DTO
and control protocol. Production construction requires HTTPS, an exact HTTPS
Origin allowlist, password-authenticated `turns:` relays, a bounded closed JSON
offer, and the consumed `product-desktop.v1` grant. Accept exactly one
receive-only VP8 video section and optional receive-only Opus audio section;
never accept upstream microphone/camera media.

Viewer bindings must not create a control channel. Controller bindings require
the current lease and fence plus one reliable ordered
`product-desktop-control.v1` channel. Decode only bounded keyboard, pointer,
and touch shapes, require sequence `n+1`, recheck continuous grant authority,
and call the injected Product input-authority port before private execution.
Keep signaling, peer, per-session, RTP, bitrate, input, and control-output
queues bounded and close on overflow or slow consumption. Public responses and
audit remain metadata-only and exclude tickets, Provider handoffs, media, and
input. Required recording fails closed until the recording slice is composed.

For each Desktop signaling/media/input change, run focused Desktop WebRTC race
tests plus the full repository gates and Contract/evidence verifiers. This
handler-level result is not a real Provider media bridge, durable policy,
production startup, advertisement, deployment, or production evidence.

Slice 9 Desktop policy changes must use `product.DesktopPolicy`; do not reuse
Browser actions or persistence. Policies are immutable positive revisions
scoped to the Product Workspace. Updates require owner authority, one exact
expected revision, idempotency, metadata-only audit, and retained historical
results. Absence, corruption, store failure, or a revision change fails closed
and terminates an established Desktop peer.

Keep the action matrix deny by default. Independently gate keyboard, pointer,
touch, clipboard read/write, Product-bound upload/download, activation, and
consent. Enforce clipboard, count, per-file, aggregate-size, canonical media
type, SHA-256 digest, and confined `/workspace/...` path bounds. Match every
transfer to the exact Product tenant, actor, Workspace, ID, direction,
completed state, digest, and byte count. Never project object references.
Microphone, camera, and host-device forwarding remain denied.

For Desktop policy or migration changes run focused Desktop policy/Gateway
race tests, the full repository gates and Contract/evidence verifiers, plus the
complete tagged Product PostgreSQL race/shuffle gate. This is policy and
same-process Gateway component evidence, not a real Provider media/input
bridge, recovery, production startup, advertisement, deployment, or production
evidence.

Slice 10 Desktop reconnect must always use a new one-use Product grant after a
Gateway peer closes. Do not revive an old consumed ticket or carry a private
media handle across Gateway restart. A consumed Desktop grant has a bounded
database-time Gateway lease; the continuous exact-binding authority check is
its only renewer. Expired Gateway leases are revoked before controller/quota
admission so a crashed process cannot hold capacity for the full grant life.

Treat resynchronization and stream configuration as closed, ordered control
messages sharing the controller sequence. Recheck grant, lease/fence, policy
revision, connection epoch, and current display dimensions before execution.
Keep negotiated codecs and bitrate ceilings immutable; expose only bounded
display dimensions/frame rate and the public audio-output aliases `default`
and `disabled`. Initial connect and in-grace recovery require media resync plus
a keyframe; repeated client requests are rate bounded and fail closed.

Slot replacement cleanup is transactional: revoke affected issued/consumed
grants, clear session handoffs, close live sessions, retire the exact old
Provider binding, and enqueue exactly one next-generation provision. Run the
focused Desktop Gateway race loop and the complete tagged Product PostgreSQL
race/shuffle gate, then the full repository and Contract/evidence gates. This
does not establish a real Provider media/input bridge or production recovery.

Slice 11 Desktop recording must remain a separate content port from Gateway
metadata audit. For `required` mode, accept an explicit bounded consent
reference, report the exact recording mode in the signaling response, and
initialize the recorder before opening the private media source. Missing
initialization or any live media/control append failure closes the connection;
never downgrade to `metadata_only` or `disabled`.

Record only bounded VP8/optional-Opus RTP and closed minimized control events.
Input recording may retain action kind, event, touch count, sequence, and event
time; configuration may retain bounded public display and audio-output aliases.
Do not retain clipboard text/results, transfer paths/IDs/digests, tickets,
handoffs, backend coordinates, or recorded content in ordinary logs, metadata
audit, or public catalog projection. Use the Product encrypted immutable
segment store, previous-digest chain, owner-authorized replay, quotas, and
retention cleanup rather than a Desktop-specific storage authority.

For Desktop recording changes, run focused Gateway race/shuffle tests, the full
repository race/shuffle and vet gates, Contract/evidence verifiers, and the
complete tagged Product PostgreSQL package against a fresh disposable store.
The real-store gate must cover concurrent quota admission, encryption,
integrity/tamper rejection, replay authorization, content minimization,
retention deletion, and object cleanup. This remains component evidence while
the Provider media source is injected and startup composition is absent.

Slice 12 development startup must keep Product policy, private content storage,
and Guest filesystem execution as separate ports. Select only the immutable
repository template; bind each attempt to the current primary slot and exact
Guest generation/capabilities; stream only validated manifest entries in
bounded chunks; and require exact authority, template/workspace revisions,
mounts, toolchains, liveness, and readiness before persisting success.

Guest materialization must reject traversal, links, unordered/oversized
manifests, offset drift, and size/digest mismatch. Keep a private rollback
journal through the Product ready commit, finalize it afterward, and recover an
interrupted swap deterministically on reconstruction. Stable health, event,
audit, and error data must not contain host paths, object paths, credentials,
Guest IDs, raw endpoints, or runtime diagnostics.

For development-environment changes, run focused Product/Guest/catalog/blob
race-shuffle and vet, plus the complete tagged Product PostgreSQL package
against a fresh disposable database. Cover ready-store failure rollback,
restart recovery, owner/tenant isolation, idempotency conflict, capability and
generation drift, revision persistence, and exact cleanup. This is component
evidence until the later independent-process release gate passes.

Slice 13 unified-Web changes must remain capability-derived and use only the
public Product API plus the public Desktop signaling route. Keep generated
client drift, exact Origin/CSRF/CSP, storage exclusion, accessible keyboard and
status behavior, bounded reconnect, recording consent, and private-coordinate
nondisclosure in the real-browser gate. Web navigation does not advertise or
prove a Provider media bridge.

Slice 14 private Desktop bridge changes must preserve the neutral closed wire
protocol under `internal/desktopmedia`. Product adapters must not import
Provider authority and Provider adapters must not import Product authority.
The Product side may carry only an already-consumed exact binding. The
Provider side must require an explicit trusted-peer authorizer, freshly
resolve and attach the handoff, compare the sandbox/session/profile/generation/
expiry tuple, continuously re-resolve authority, and close on any drift,
dependency loss, malformed input, timeout, overflow, or slow consumption.

Run focused private-bridge race tests and the complete tagged Product
PostgreSQL race/shuffle package. The composed real-store gate must cover public
WebRTC through the private bridge, ordered fenced input, required recording,
policy replacement, Origin/ticket/owner attacks, object deletion, and exact
tenant-row cleanup. Also run full race/shuffle, vet, both Contract verifiers,
and retained Phase 3/4 evidence verifiers. This is same-repository
same-process composition evidence; independent Desktop/Guest roles, real
display/control, startup advertisement, and the strict evidence bundle remain
the Slice 15 gate.

Slice 15 changes must keep Product, Gateway, Provider, Desktop, and Guest as
separate OS processes; start with fresh pinned PostgreSQL and fresh object/
Guest state; select the exact locked base and Desktop Provider identities,
signed Desktop image, native platform digest, and development template; and
derive capability readiness from live dependencies. The gate must cover real
display capture and controller input, development materialization, Product/
Gateway/Guest restart, Provider dependency loss, Origin/ticket/tenant denial,
recording integrity, and exact process/row/object/runtime/container cleanup.

Run the final release gate and strict manifest verifier with:

```bash
PRODUCT_PHASE5_EVIDENCE_OUTPUT="$PWD/docs/audits" \
  go test -race -tags=phase5desktopgate \
  -run '^TestProductPhase5DesktopReleaseGate$' -count=1 -v \
  ./productphase5gate

go run ./cmd/verify-product-phase5-evidence \
  -manifest docs/audits/product-phase-5-desktop-evidence.json
```

The Go test package runs from its own directory, so callers that set an output
path programmatically must pass an absolute path. A passing Slice 15 gate
authorizes capability advertisement only in that exact topology; it does not
authorize production command composition, deployment, HA, hostile
multi-tenant, independently implemented caller, or production-readiness
claims.

## Product Phase 6 production-hardening discipline

The Slice 6 one-shot Product/Provider migration CLI may report a fixed,
closed `openDirectV3Postgres` startup stage when connection setup fails. The
stage comes only from trusted branch selection, never from an underlying
error string; unknown errors remain generic. Product/Provider runtime and
public client errors keep their previous generic text. Do not print raw
signer, CRL, Vault, DSN, socket, endpoint, certificate, SQL or driver errors
while diagnosing this path. Separate guard-construction from first live pull,
test failure cleanup and non-leakage, and rebuild the source-bound role
candidate after any runtime change. The R8 migration failure and the R9
diagnostic boundary are recorded in the
[Slice 6 PostgreSQL component audit](audits/product-phase-6-slice-6-postgres-v2-component.md).

For the successor peer-bootstrap correction, agent and controller constructors
must privately copy and completely validate the Profile/source snapshot before
compiling their bounded source index. Per-request signed authority, Unix peer,
deadline, purpose/owner and full CRL verification remain unchanged. The
one-shot migration may additionally print only a reviewed `class=` suffix for
the `peer-bootstrap` stage; no raw cause enters it. The E-only bounded
observer must reject missing, duplicate, unknown, oversized or multiline
classes and compare its closed set against the frozen runtime producer source.
Measure constructor cost separately from first-pull cost under the actual
agent/controller quotas. The agent's `manager.Bootstrap` has a separate
15-second parent deadline after provider construction; the Product migration
peer-CRL pull is bounded to 2 seconds, while the harness observes 45 seconds
from Docker start to signer socket readiness. A green component measurement
is not a substitute
for the source-bound real issuer/SQL gate and exact cleanup.

Browser action-ingress external credentials have two distinct Gateway-family
secret purposes: `action_history_witness_dsn` and
`capacity_valkey_credentials`. The witness binding belongs only to the
action-ingress material agent and runtime. Gateway and action ingress may each
hold capacity credentials, but must use separate bindings and ACL users;
sharing logical `RoleGateway` does not authorize sharing a secret. The witness
is an exact single-target `postgres://`/`postgresql://` URI with
`sslmode=verify-full`; capacity is a canonical three-field versioned JSON
without any endpoint or TLS setting. Use the deployment-bound registry and
the fixed broker-alias adapters. Do not parse Redis credentials from a URI,
accept pgx `BeforeConnect`, or log the secret document/DSN/driver auth error.
This component rule does not replace the real credential-rotation, Redis ACL,
PostgreSQL witness, broker and network Slice 6 gates.

Browser v2 tenant binding is a new private HMAC definition, not the historical
`sha256:v1:` format. Use `productgateway.DeriveBrowserTenantBinding` only with
the dedicated 32-byte Product/Gateway material purpose
`browser_tenant_binding_key`, the exact key version fixed in durable Product
handoff metadata, its exact non-secret binding reference/purpose/role/digest,
and the nine closed fields documented in ADR 0052. Migration 14 rejects
updates to a selected row; key rotation creates a new exact handoff instead
of rewriting an existing one. Do not include grant ID, Redis capacity claim,
expiry, connection epoch or Product
control lease in this stable digest. Reconnect to the same handoff must keep
the same value; a new reference/revision/generation/audience must differ.
`internal/browserhandoffv2.DecodeOpen` rejects unknown, duplicate, omitted,
noncanonical and digest-drifted documents; the Provider must additionally
verify exact delegated peer/route and current Provider-local authority before
binding. The separate `cdpfence.Ingress` must remain the unique per-action
execution path. A passing HMAC unit test, Docker CDP test or PostgreSQL replay
test is not the Browser v3 process or Phase 6 full-system gate.

The Desktop private `desktophandoffv2` package defines canonical prepared,
start and started messages. The Provider v2 handler reserves capacity at
prepare without opening the real media reader; the Product adapter waits for
the public WebRTC sender/recording/demultiplexer readiness, then starts and
revalidates authority before forwarding frames. Production Desktop Provider
private ingress rejects the historical v1 streaming subprotocol.
Keep the original absolute connection/first-media deadlines and fail-closed
runtime queue behavior. Under race instrumentation the historical immediate
v1 stream can fill its 32-frame preconnection buffer before WebRTC connects;
do not treat a green non-race v1 integration or a fake single-RTP-packet v2
test as the real decoded-frame/Docker gate. The arm64 native image tagged test
now reassembles a complete broker VP8 keyframe and decodes it with ffmpeg in
the read-only candidate container via stdin; this is broker-level evidence,
not proof that a real Product WebRTC client displayed a v2 private-bridge
frame.

The complete Slice 6 runtime inventory has one logical Provider role but
three separate process profiles for coding-shell, Browser-only and
Desktop-only. Each process requires its own deployment/principal digest,
UID/GID, TLS agent/socket and exact Product/Gateway private edges; only its
matching Browser or Desktop instance may dial that runtime role. The
canonical profile's runtime-edge validator rejects omitted or aliased edges.
This configuration checkpoint is not permission to launch one all-capability
Provider or to advertise Browser/Desktop before the corresponding real
production composition and all-principal gate pass.
Browser/Desktop private role v3 configuration rejects every static TLS
certificate/key path or binding and selects an exact profile-derived
Provider-instance attach edge and separate role-to-backend edge. The attach
listener and backend client each use a live role signer and their own
directional peer-CRL guard; both upgraded WebSocket directions have bounded
lifetimes and drain on revocation/shutdown. This code path is not full-graph
evidence. The two backend server identities must each declare exactly one
operator-fixed DNS SAN in the canonical profile and signed certificate;
their numeric target IP remains the dial address, while the pinned DNS name
is used only for TLS ServerName/hostname verification. Agent/controller
policy checks already require the configured DNS SAN to equal the profile.
Guest v3 follows the distinct Guest→Product private `/agent` edge with its
own live client signer and outbound peer-CRL guard. Its material registry
contains only the Guest business signing key; TLS keys are never resolved
from that registry.
The Product v3 candidate now requires a separate `guest_control` numeric
listener and pinned `peer_crl_role_file`, `peer_crl_role_digest`, and
`peer_crl_source_mapping_digest`, plus an explicit bounded
`guest_control_max_connections`. It mounts only `/agent`, composes the real
Hub and Product PostgreSQL Guest-binding authenticator, and drains upgraded
sockets. This is not Files/Development production API composition or the
full-process gate; keep their capability unavailable until actually wired.
For every live mTLS edge, the guard derives CRL timeout and polling interval
from the exact local principal's drain bound. The 10-second candidate caps
both at 2 seconds, reserves a 1-second total socket-close budget, and closes
active sockets at the earlier of source freshness or CRL expiry. Do not cite
the 30-second CRL age as a 30-second disconnection grace period. Actual Vault
publication, scheduling and full-capacity close timing remain gate evidence.

The Phase 6 workload TLS agent retains its frozen `workload-tls-agent.v1`
certificate/signing message protocol. The peer-revocation capability is a
separate `workload-tls-agent.v2` read-only CRL pull, enabled only by the
explicit `workload-tls-agent-config.v3` and a private canonical operator
source document whose full digest is pinned in the agent and controller
configurations. Provider/Gateway live-signer configurations additionally
require a private role-derived edge/issuer document, its digest and the full
source-mapping digest. A fresh zero-peer CRL bootstrap is part of readiness;
handshake and active-connection polling still use the actual TLS-verified
issuer/leaf. Provider/Gateway live-signer role-config v3 is an unpublished
draft tightened in place: all three peer-CRL binding fields are mandatory,
and old development snapshots must be regenerated rather than silently
defaulted or downgraded. The pre-CRL `workload-tls-agent-config.v2` command
configuration is retired as of2026-10-25; it is rejected even with source pins
or the current request TTL. This retires a configuration compatibility path,
not the active `workload-tls-agent.v2` CRL message protocol. Controller
pre-CRL config.v3 is likewise retired; all accepted command configurations bind
private CRL sources and use the same backdated request TTL. The current CRL
builders remain unchanged pending joint Profile/consumer/harness migration.
The unpublished Browser and Desktop executor backend authority v2 likewise
requires `peer_crl_role_file`, `peer_crl_role_digest` and
`peer_crl_source_mapping_digest`. Both entrypoints verify the matching
role-derived document and their own profile trust edge before serving; old
authority snapshots are invalid, with no static-key or no-CRL production
fallback. Backend `/readyz` checks live signer, a fresh peer-CRL pull and its
CDP or Desktop broker dependency. The connection registry includes hijacked
WebSockets so revocation or source loss closes the downstream and its upstream
transport. The historical static-file component helper remains separate from
this production path and does not establish production readiness.
Generate each role's minimal canonical binding from the pinned operator inputs:

```bash
go run ./cmd/derive-phase6-peer-crl-role \
  -profile /absolute/profile.json -profile-digest 'sha256:<64-lowercase-hex>' \
  -sources /absolute/sources.json -sources-digest 'sha256:<64-lowercase-hex>' \
  -principal-digest 'sha256:<64-lowercase-hex>' \
  -output /absolute/private/role.json
```

The command creates mode-0600 output only if absent, prints only the
role/mapping digests for configuration, and never copies Vault locators into
the role file. The operator must provision that file for the intended role
UID and mount it read-only; the generator does not change ownership or grant
role access itself. The deployment gate must observe the final owner/mode.
Give each agent and role
different UIDs/GIDs. The one shared signer directory is owned by the agent
UID and role GID, mode 0710; the socket is owned by the agent UID, mode 0666.
This process has the private `KindTLSAgent` identity, not the
`KindMaterialAgent` identity of the independent Vault KV credential process;
the TLS agent cannot receive a workload-credential.v2 Vault token. The PKI
requester-to-subject relation is one-to-one, including separate executor and
per-egress-broker agents.
The certificate-controller's read-only signed peer-CRL pull requires its
explicit v4 command configuration and source document; v3 remains the
historical issuance/revocation path. Both use the same
canonical profile-derived principal registry. Give every TLS agent its own
controller endpoint: controller-UID owner, agent-GID 0710 directory, 0666
socket, controller read-write and that agent read-only mounts. The one
controller-internal managed Vault TLS self endpoint is the explicit 0700/0600
same-UID exception. Controller response and agent CSR request public-key
digests are bound separately; never substitute the Vault CA/trust bundle for
either key. The controller must reject incomplete or extra listener/policy
sets, not merely accept individually valid requests.
The canonical profile also owns directional `trust_anchors`: bounded strict
CA PEM is read once from a non-writable, profile-declared read-only artifact,
checked against its original-byte SHA-256 and consumed without reopening the
path. Executor, broker and controller commands must not accept arbitrary CA
bundles in their production authority. Vault server verification and the
controller's bootstrap client-chain validation use distinct anchor purposes.
The canonical Phase 6 security profile must contain a `tls_agent_bindings`
entry for every such key owner. The production TLS-agent command requires
its private profile file and exact profile digest, and checks the requester,
subject, issuer policy/Vault role and socket against that entry; the egress
broker checks its own subject-to-agent entry before connecting. Component
tests of these checks are not a substitute for the real all-process mTLS gate.
Do not grant socket access with supplementary groups or `CAP_CHOWN`, mount the
directory into any third role, or copy the historical 0700/0600 same-UID
layout into a production configuration. The agent validates exact peer
credentials before reading a bounded frame; stalled and half-frame peers
must not block shutdown. The tagged distinct-UID Docker checkpoint is:

```bash
SANDBOX_RUNTIME_PHASE6_TLS_SOCKET_DOCKER=1 \
  go test -tags=integration -run '^TestDockerDistinctUIDTLSAgentSocket$' \
  -count=1 -v ./internal/workloadtlsagent

SANDBOX_RUNTIME_PHASE6_PKI_SOCKET_DOCKER=1 \
  go test -tags=integration -run '^TestDockerDistinctUIDTwoAgentCertificateController$' \
  -count=1 -v ./internal/workloadpki
```

It tests the socket/signing boundary with a fixture issuer, not the production
broker, Vault PKI, complete agent inventory or Slice 6 release evidence.

Follow the exact order in
[`plan/product-v1-phase-6-production-hardening.md`](plan/product-v1-phase-6-production-hardening.md)
and ADR 0051. Do not turn Phase 3-5 tagged role processes into operator
configuration by copying test fixtures or generated credentials into a command.
Product, Provider, Gateway, Guest, Browser, Desktop, and the local API remain
separate roles with separate configuration and readiness.

Slice 1 `product serve` is development-only. Its `product_process` section is
explicitly enabled, loopback-only and strict about unknown file keys. The
PostgreSQL DSN and frozen identity document must be distinct absolute,
non-empty, bounded, mode-`0600` regular files without symlinks. The identity
document uses the exact `sandbox-runtime-product-static-identities-v1` version
and at most 128 bindings. Static identity is not allowed in later standalone or
production composition.

Run PostgreSQL migrations and a startup ping before binding the Product
listener. `/livez` proves only that the process transport is serving;
`/readyz` rechecks only the currently composed process dependencies. Product
capability readiness remains the authenticated tenant-aware capability
document and must stay empty in Slice 1. The unavailable primary-slot policy
must reject mutation before any outbox or external work.

For Slice 1 changes, run:

```bash
go test -race -shuffle=on -count=1 \
  ./config ./internal/secretfile ./productapi/identityfile \
  ./productapi/process ./cmd
go test -race -shuffle=on -count=1 ./...
go vet ./...
go run ./cmd/verify-contract -source-root .
go run ./cmd/verify-product-contract -source-root .
go run ./cmd/verify-product-phase3-evidence \
  -manifest docs/audits/product-phase-3-standalone-evidence.json
go run ./cmd/verify-product-phase4-evidence \
  -manifest docs/audits/product-phase-4-browser-evidence.json
go run ./cmd/verify-product-phase5-evidence \
  -manifest docs/audits/product-phase-5-desktop-evidence.json
```

Also run one disposable real-PostgreSQL smoke of `product serve`, including
authenticated empty capability discovery, rejected Workspace mutation,
database-loss readiness closure, signal shutdown and complete container/
temporary-secret cleanup. That smoke remains local process/dependency evidence,
not deployment or production qualification.

Slice 2 production-kernel mode removes static identity from the production
path. Its current Slice 5 hardening requires the explicit
`sandbox-runtime.product-process.v2` schema and rejects the former TLS, key-ring
and migration/runtime DSN path fields. Before runtime startup, execute the
separate one-shot `sandbox-runtime product migrate` command with
`sandbox-runtime.product-migration.v1`. That configuration admits only one
migration DSN through a no-cache, one-resolution agent/socket; the agent,
socket, registry, pool and migration process must all be gone before runtime.
The long-running Product v2 profile admits only the TLS 1.3 certificate/private
key, runtime DSN and strict `sandbox-runtime-product-access-key-ring-v1`
document. Its different agent socket parent is mode `0700`, the socket is mode
`0600`, both peers verify UID/GID, and readiness resolves only those four
bindings after the bounded cache lifetime. Production does not fall back to
files, inline values, migration authority or automatic migration. The key ring contains 1..32 Ed25519 public keys with
explicit UTC validity windows and an exact revoked-key list. Rotation uses an
overlapping ring and process replacement; revocation requires a subsequent
ring revision and process replacement.

The migration and runtime role names live in different configurations and each
must match `current_user`. The migration role applies the exact ledger and must
own schema DDL. The runtime role must have schema
usage, read-only migration-ledger access, application-table DML, and no schema
create authority. Runtime startup and the dependency worker perform the exact
read-only 13-migration digest/version check. Missing, modified, or newer schema
state fails closed.

Production `/livez` proves only the TLS process is serving. `/readyz` follows
the dependency worker and closes on PostgreSQL or schema loss, then recovers
only after a complete successful check. The authenticated capability snapshot
reports `product.workspace=unavailable` because Slice 3 Provider and Slice 4
public data planes are not composed into the Product process; Workspace
mutation is rejected before any row/outbox write.

For Slice 2 changes, run the ordinary full race/shuffle, vet, both Contract
verifiers, and retained Phase 3-5 evidence verifiers. Also run:

```bash
go vet -tags=integration ./cmd
SANDBOX_RUNTIME_PRODUCT_PROCESS_INTEGRATION=1 \
  go test -race -tags=integration -count=1 \
  -run '^TestProductProcess(Development|ProductionKernel)Integration$' -v ./cmd
```

The production process gate uses a pinned disposable PostgreSQL 16 container,
separate migration-agent, migration-job, runtime-agent and Product OS
processes, and no production secret files. It proves pre-migration bind denial,
cross-purpose binding denial, one-shot migration socket/process/connection
cleanup, agent-loss readiness closure and agent-restart recovery. The local
processes share the host UID and record `distinct_os_uid_established=false`;
distinct production service accounts remain a Slice 6/11/14 deployment gate. The
separate workload-agent gate uses pinned Vault 2.1.1 KV v2 over TLS and a
least-scope fixture token to prove certificate overlap, agent restart, Vault
loss and exact socket/container cleanup. The fixture token environment variable
is integration-only and is not a supported production bootstrap mechanism.
Together with a real built Product binary, the gate also proves auth precedence,
exact schema compatibility, runtime DDL/ledger-write denial, bounded pool
exhaustion, TLS downgrade denial, unavailable capability projection,
pre-persistence mutation rejection, database loss/recovery, process restart,
migration-connection release, nondisclosure, signal shutdown and exact
container cleanup. This remains local process/component evidence, not a
role-specific deployment or production-readiness result.

Slice 3 `provider serve` is a separate production-only role. Never enable its
`provider_process` section for root `serve` or `product serve`; all three
commands reject mixed authority. The Provider listener requires TLS 1.3 mTLS,
an exact URI-SAN allowlist, one frozen protected-admission issuer/audience and
1..32 SPKI verification-key files. Its loopback listener contains only bodyless
`/livez` and `/readyz`; it must not grow `/instances`, Provider Contract,
Product, diagnostics, or private-coordinate routes.

The Provider migration/runtime DSN files and configured roles are exact and
distinct. The migration role owns DDL and closes before bind. The runtime role
has schema usage, ledger read, and control-row select/update only; it must not
create schema objects, mutate the ledger, insert a replacement singleton, or
delete state. Runtime startup and readiness verify the exact Provider migration
ledger read-only.

Provider-local lifecycle, exec, Terminal, artifact, usage, Desktop, opaque
reference and admission-guard documents share one PostgreSQL aggregate-row
lock. This is a correctness-first transactional boundary for Slice 3. Preserve
the established strict repository snapshots; because they may contain private
NUL-separated scope keys that PostgreSQL JSONB rejects, store their bounded raw
JSON bytes as base64 JSON strings and decode before strict import. Do not expose
the encoded document or database diagnostics through stable APIs or probes.

Select exactly one Provider profile per process. `coding_shell` must compose
the complete Docker lifecycle, exec, Terminal connect/control, artifact, usage,
operation aggregation and protected admission graph before advertising the
five locked capabilities. `desktop` must use the locked publication,
architecture, provenance verifier, restricted egress, lifecycle/session/
reference/usage graph and advertise only `sandbox.desktop`. The Provider v1
Contract forbids combining those shapes in one snapshot.

For Slice 3 changes, run the ordinary full race/shuffle, vet, both Contract
verifiers and retained Phase 3-5 evidence verifiers. Also run:

```bash
go vet -tags=integration ./cmd ./provider/adapter/postgres
SANDBOX_RUNTIME_PROVIDER_PROCESS_INTEGRATION=1 \
  go test -race -tags=integration -count=1 \
  -run '^TestProviderTransactionalStateIntegration$' -v \
  ./provider/adapter/postgres
SANDBOX_RUNTIME_PROVIDER_PROCESS_INTEGRATION=1 \
  go test -race -tags=integration -count=1 \
  -run '^TestProviderProcessProductionIntegration$' -v ./cmd
SANDBOX_RUNTIME_DOCKER_INTEGRATION=1 \
  go test -race -tags=integration -count=1 \
  -run '^TestProviderDockerLifecycleIntegration$' -v \
  ./provider/lifecycle/driver/docker
SANDBOX_RUNTIME_DESKTOP_ADAPTER_INTEGRATION=1 \
  go test -race -tags=integration -count=1 \
  -run '^TestDesktopBrokerTransportIntegration$' -v \
  ./provider/desktop/driver/docker
```

These gates are local role-process, database, and backend evidence. Slice 3
does not qualify PostgreSQL HA/TLS, throughput, independent failure domains,
deployment assets, public data planes, complete Product dispatch, SLOs,
hostile-multitenant safety, or production readiness.

Slice 4 uses separate Gateway, Guest, Browser and Desktop commands plus the
operator-owned Browser/Desktop executor backends. Production Desktop accepts
only `executor.v2`; Provider signs the short-lived broker statement and remains
the only PostgreSQL, handoff and Docker authority. Build the local candidate
only after the implementation worktree is clean and committed:

The Phase 6 candidate recipe requires Go 1.26.8 and a per-architecture closed
APK lock. Run it under `mise exec go@1.26.8 --` (or an equivalent exact
toolchain). An optional `SANDBOX_RUNTIME_DESKTOP_APK_CACHE` must point to an
absolute directory containing precisely the verified lock archives; an invalid
cache never falls back to live downloads. The historical Phase 5 `build.sh`
and publication workflow are not substitutes.

The source-bound candidate unit tests also require Go 1.26.8. For the full
repository suite, clear `GOROOT` after `mise exec`: the Conformance Runner
intentionally rejects an externally supplied `GOROOT`, while the selected Go
binary remains first on `PATH`:

```bash
mise exec go@1.26.8 -- env -u GOROOT go test -race -shuffle=on -count=1 ./...
mise exec go@1.26.8 -- env -u GOROOT go vet ./...
```

On this macOS Docker Desktop host, Phase 6's large security-profile negative
suite can approach Go's default **per-package** ten-minute test timeout when
all repository packages run at default package concurrency. An observed
default full race run passed, but a later default run timed out in
`internal/phase6security` at the package limit; the exact failing shuffle
seed passed when the complete package was rerun alone. For a locally
resource-constrained verification run, retain all packages, race, shuffle,
count=1 and the original package timeout while limiting *package* concurrency:

```bash
mise exec go@1.26.8 -- env -u GOROOT GOTOOLCHAIN=local \
  go test -race -shuffle=on -count=1 -p=2 ./...
```

Record the default-run failure separately; a passing `-p=2` run does not
retroactively pass default concurrency. Do not reduce package-internal
parallelism, business deadlines, security assertions or the test set. This
local setting is not a CI result: `.github/workflows/ci.yml` retains its
default test command and 15-minute job timeout. The current Phase 6 Slice 6
record and exact non-claims are in the
[startup audit](audits/product-phase-6-slice-6-startup.md).

```bash
mise exec go@1.26.8 -- profiles/desktop/image/build-phase6-candidate.sh \
  linux/arm64/v8 /absolute/private/path/desktop-phase6-candidate.json \
  /absolute/private/path/workload-accounts.json

SANDBOX_RUNTIME_DESKTOP_MUX_INTEGRATION=1 \
SANDBOX_RUNTIME_DESKTOP_CANDIDATE_MANIFEST=/absolute/private/path/desktop-phase6-candidate.json \
  go test -tags=integration -count=1 \
  -run '^TestDesktopMuxRealCandidateExecutorChain$' -v \
  ./provider/desktop/driver/docker

SANDBOX_RUNTIME_PHASE6_SLICE4_GATE=1 \
SANDBOX_RUNTIME_DESKTOP_CANDIDATE_MANIFEST=/absolute/private/path/desktop-phase6-candidate.json \
SANDBOX_RUNTIME_PHASE6_SLICE4_EVIDENCE=/absolute/private/path/product-phase6-slice4-evidence.json \
  go test -tags=phase6slicegate -count=1 \
  -run '^TestPhase6Slice4ReleaseGate$' -v ./productphase6gate

go run ./cmd/verify-product-phase6-evidence \
  -source-root "$PWD" \
  -manifest /absolute/private/path/product-phase6-slice4-evidence.json
```

The final repository verifier requires the implementation revision to remain a
current-history ancestor and permits only committed `README.md`/`docs/`
evidence changes after it. The local candidate is neither a published/signed
artifact nor production qualification; complete public Product E2E remains a
non-claim. The accepted canonical Slice 4 result is archived at
[`audits/product-phase-6-slice-4-evidence.json`](audits/product-phase-6-slice-4-evidence.json)
with manifest digest
`sha256:d01b3c41a0094657f18b4014b0649a799ea7fcf0e4ccaf07aa82cdd2052cc0d2`.

Once later Phase 6 source work begins, the default finalization verifier must
continue to fail because current HEAD is outside the Slice 4 claim. Preserve
the historical result only through the explicit ADR 0053 retained command:

```bash
go run ./cmd/verify-product-phase6-evidence \
  -mode retained \
  -slice product-v1-phase-6-slice-4 \
  -source-root "$PWD" \
  -manifest "$PWD/docs/audits/product-phase-6-slice-4-evidence.json" \
  -closure-record "$PWD/docs/audits/product-phase-6-slice-4-closure.json"
```

The successful JSON result is historical only and must say
`current_head_covered=false`. Run it alongside, never instead of, the current
slice's development or finalization gate. Do not edit, move, replace or delete
the retained manifest or closure record.

Phase 6 continuation foundations are covered by the focused packages
`internal/secretref`, `internal/netpolicy`, `internal/artifactverify`,
`internal/backup`, `internal/phase6profile`, and `internal/telemetry`. Their tests prove only bounded
reference, policy, manifest, restore, and metric semantics. They do not replace
real KMS/HSM, certificate issuance, independent coordination/object storage,
published signed images, backup drills, deployment, SLO, or release gates.

Slice 5 extends the existing `internal/secretref` boundary; do not add a second
reference parser, file-secret reader, rotation state model or envelope cipher.
Canonical scoped bindings contain the exact purpose, tenant, role, version and
opaque reference. Production binding decode rejects inline/file values,
unknown or duplicate fields, non-canonical JSON and unsafe URL forms. Reuse
`internal/secretfile` for the remaining documented private-file inputs.

External KMS/HSM adapters implement the opaque `EnvelopeKeyProvider`: role
processes may submit bounded plaintext and mandatory associated data, but the
adapter must not return raw KMS key bytes. Secret caches are bounded by both
TTL and provider validity, preserve cancellation/deadlines, clear material on
every removal path and prevent an in-flight resolution from repopulating after
invalidation. Provider-specific endpoints, references and diagnostics stay out
of stable APIs, logs, probes, audits and evidence.

The Product recording KMS vertical uses `rkms1:` handles reconstructed against
protected `EnvelopeBindingSet` configuration. It never treats a handle as KMS
authority, never accepts legacy `rkey:` material in the production store, and
never performs read-path migration. See
`docs/migrations/product-phase-6-recording-key-handle-v1.md` before changing a
recording store in an environment with durable data.

Run the real Vault Transit component gate with the repository-pinned Vault
2.1.1 manifest-list digest
`sha256:47f14a6acb98f48d798a07df7c83f23a6e636e1cf724c5f8ff165cb32667a1e2`:

```bash
SANDBOX_RUNTIME_VAULT_TRANSIT_INTEGRATION=1 \
go test -tags=integration -count=1 \
  -run '^TestVaultTransitRecordingStoreIntegration$' -v \
  ./product/adapter/recording/kms
```

The test starts Vault with TLS, creates a non-exportable Transit key and
least-scope short-lived token, verifies rotation/restart/loss/cleanup, and
removes the run-owned container. A pass is real-adapter component evidence;
it is not the Slice 5 independent-process or deployment gate.

For a leaf-only Slice 5 `internal/secretref` checkpoint, run:

```bash
go test -race -shuffle=on -count=20 ./internal/secretref
go vet ./internal/secretref
go run ./cmd/verify-product-phase6-evidence \
  -mode retained \
  -slice product-v1-phase-6-slice-4 \
  -source-root "$PWD" \
  -manifest "$PWD/docs/audits/product-phase-6-slice-4-evidence.json" \
  -closure-record "$PWD/docs/audits/product-phase-6-slice-4-closure.json"
```

This impact-scoped loop does not replace the root race/vet and Contract checks
at a stable implementation checkpoint or final Slice 5 seal. Rebuild runtime
candidates and run real KMS/database/Docker/independent-process gates whenever
the change reaches their adapter, composition, configuration or image path.
Never use component evidence as a substitute for those gates.

For the Slice 6 Desktop security gate, configure the independent Desktop
Provider with `provider-process.v3`, `deployment_level=local_candidate`, the
same mode-0600 candidate manifest, and `desktop.local_candidate_source_root`
pointing to the exact committed checkout used to build it. Startup checks the
manifest against that source tree and the Docker adapter inspects the actual
loaded image. The Contract, private `/desktop` and outbound `/executor`
transports use the Desktop Provider's live TLS/CRL edges; raw or static TLS
keys are not accepted. `application.mode=production` selects the protected
command path, not an artifact release claim. Desktop v3
`deployment_level=production` remains rejected until Slice 7 publishes and
independently verifies the matching executor-v2 runtime and repeats affected
security gates.

Slice 6's new gate preparation is not a release test. On a clean committed
checkout with Go 1.26.8, build a local-only real command candidate and run
its opt-in high-UID/raw-OCI component smoke:

```bash
mise exec go@1.26.8 -- profiles/phase6/local-role/build.sh \
  linux/arm64/v8 core
SANDBOX_RUNTIME_PHASE6_LOCAL_ROLE_INTEGRATION=1 \
  mise exec go@1.26.8 -- env -u GOROOT go test -race -tags=integration \
    -count=1 -run '^TestLocalCoreCandidateRunsAsHighUID$' \
    ./profiles/phase6/local-role
```

`phase6slice6gate` currently checks the frozen 16-scenario routing plan and
opt-in strict profile/source/candidate/loaded-image preflight. Its separate
opt-in Docker ownership component accepts the exact `image=sha256:...` from
a local role build of the same clean HEAD and exercises one real high-UID role
command on a run-labeled internal network, followed by exact container,
network and volume label inventories:

The newer pre-profile image-supply component uses
`SANDBOX_RUNTIME_PHASE6_SLICE6_IMAGE_SUPPLY=1` with
`SANDBOX_RUNTIME_PHASE6_SLICE6_SOURCE_ROOT`,
`SANDBOX_RUNTIME_PHASE6_SLICE6_SOURCE_REVISION`,
`SANDBOX_RUNTIME_PHASE6_SLICE6_ROLE_CANDIDATES`,
`SANDBOX_RUNTIME_DESKTOP_CANDIDATE_MANIFEST`, and
`SANDBOX_RUNTIME_PHASE6_SLICE6_BROWSER_ARCHIVE`. It reopens exactly one
private source-bound candidate/archive for each of the 12 reviewed local
command targets, the matching Desktop candidate, and the locked Browser OCI
chain. It does not construct the remaining profile fields, launch a role, or
count as a release scenario.

```bash
SANDBOX_RUNTIME_PHASE6_SLICE6_RESOURCE_LEDGER=1 \
SANDBOX_RUNTIME_PHASE6_LOCAL_ROLE_IMAGE=sha256:<exact-local-role-image> \
  mise exec go@1.26.8 -- env -u GOROOT go test -race \
    -tags=phase6slice6gate -count=1 \
    -run '^TestPhase6Slice6DockerResourceLedger$' ./productphase6gate

SANDBOX_RUNTIME_PHASE6_SLICE6_NETWORK_GRAPH=1 \
  mise exec go@1.26.8 -- env -u GOROOT go test -race \
    -tags=phase6slice6gate -count=1 \
    -run '^TestPhase6Slice6ProfileNetwork' ./productphase6gate
```

The full gate's profile must come from the repository-owned reviewed desired
inventory plus bounded run parameters and verified real bootstrap artifacts.
Freeze its canonical digest before any application role starts; do not use the
synthetic `validProfile()` fixture or let observed containers redefine expected
identity, CIDR, UID/GID or trust edges. The reviewed network inventory is a
first module only: `VerifySlice6DesiredNetworks` rejects an internally valid
profile with an unreviewed network graph or different /24 allocation, and
`VerifySlice6DesiredPrincipalIDs` freezes the distinct static container UID/GID
mapping. Dynamic Desktop/Browser slot accounts still require their own
candidate-image allowlist check. `Slice6DesiredEndpointAddress` plans each
declared member IP before launch; actual raw Docker inspection must later be
checked with `VerifySlice6DesiredEndpointObservation`. The source-bound core
Docker ownership smoke uses the reviewed Provider UID/GID, role network and
planned IP, but executes only `--help`, not a Provider listener.
`VerifySlice6DesiredTrustEdges` freezes the 117-edge base inventory; the
separate final external-target verifier requires 20 additional direct edges,
32 isolated physical external paths and 9 PostgreSQL-purpose signers.
`BindSlice6DesiredNetworkPlan` readdresses an already
valid draft to the reviewed IPAM plan and recomputes profile/ingress digests.
This is a pre-freeze transformation, not an observer or complete profile
generator. `VerifySlice6DesiredIngress` additionally rejects an unreviewed
host-published port, relay frontend IP, upstream IP or relay resource limit.
`VerifySlice6DesiredEdgeAddresses` requires every local numeric mTLS target to
equal the recipient's preplanned address, even if another address inside the
same subnet would be accepted by the generic profile validator.
`VerifySlice6DesiredExternalServices` freezes the five external names,
SPIFFE URIs, DNS SANs and inbound edge IDs but does not attest their images
or certificates.
`VerifySlice6DesiredEgressPolicies` fixes the five local alias, broker and
authority policies while leaving actual signing keys and live broker behavior
to independent gate observation.
Its Product positive-control alias is the existing public Docker Registry
HTTPS API, not a run-owned image; DNS results in `198.18.0.0/15` remain
forbidden, including if a local VPN or resolver maps that name there.
`VerifySlice6DesiredTrustAnchors` fixes the five bundle roles and consumers
without treating a fixture digest as observed CA material.
`VerifySlice6DesiredTLSIdentities` fixes the static SPIFFE/SAN/EKU/timing
inventory without substituting for live signer/CRL/handshake evidence.
`SANDBOX_RUNTIME_PHASE6_SLICE6_DOH_PREFLIGHT=1` runs a separate, bounded,
TLS-verified wireformat bootstrap diagnostic to an explicit DoH endpoint;
it does not exercise Product or the egress broker. A response exceeding the
profile's `DNSMaxAnswers` must fail closed, not be truncated. The reviewed
Product policy alone permits 16 complete A+AAAA answers for its sole
`registry-probe` target; the four other policies retain 8. Tests exercise
16/17-answer and poisoned-last-address rejection before numeric dialing.

The network component creates exact isolated/NAT Docker bridges, verifies
their raw inspection, observes a disposable running member, rejects an extra
member and checks run-owned cleanup. It is not an authenticated service
chain or protected-role egress test. There is no Slice 6 release runner or
success manifest yet. Do not reinterpret a passing preflight, network or
resource-ledger component, role-image smoke or the historical
`phase6slicegate` as a completed full-inventory security gate.

`BuildSlice6FinalExternalProfileTarget` is a source-level construction step
over an already valid reviewed draft. It closes the 82-deployment inventory,
32 external physical paths, 37 external edge IDs and 9 dedicated PostgreSQL
client-signer bindings into one Profile. The shared PostgreSQL candidate
selects one exact nine-rule `hostssl` HBA; the historical two-role Provider
HBA is rejected in this final scope. This does not start the 82 processes,
load HBA/CA files, issue certificates, prove SQL grants or produce Slice 6
evidence. Those remain full-gate work, and Phase 6 remains 5/15.
Final offline admission requires this full Profile and checked local image
locations; a structurally valid intermediate 28-path profile cannot pass.
For the shared PostgreSQL scope, the evidence must list all nine approved
source `/32` CIDRs in HBA rule order rather than reuse the historical one-CIDR
Provider-only proof field.
The opt-in shared-HBA component diagnostic uses the pinned PostgreSQL 16
image, one actual server attached to all nine dedicated isolated Docker
bridges, one client per bridge and exact `.2/.3` endpoints:

```bash
SANDBOX_RUNTIME_SHARED_POSTGRES_HBA_INTEGRATION=1 \
  mise exec go@1.26.8 -- env -u GOROOT go test -tags=integration \
    -count=1 -run '^TestRealSharedPostgresNineSourceHBA$' \
    ./internal/phase6egress
```

It checks raw network inspection, the read-only HBA/CA mount, PostgreSQL's
parsed 12-rule file, all nine exact source/database/CN/SCRAM logins, mismatch
denials, server restart and run-owned cleanup. Its test-local CA and SQL
setup are deliberately diagnostic: it does not prove Vault PKI issuance,
real command/agent binding, migration DDL grants or the 16-scenario gate.

The not-yet-accepted Slice 6 private evidence format is version 3. A final
run must generate one fresh 128-bit lowercase-hex `run_id` and retain
`manifest.json`, `receipt-index.json`, and each indexed mode-0600 raw
observation and companion envelope under one private bundle root. The index
must resolve every runtime process, container, network, component, external
probe, scenario and cleanup digest in the manifest. Build/archive/source
digests are immutable inputs and are not rewritten with each run ID. The
standalone manifest validator checks structure only. The neutral bundle
verifier checks private files and same-run internal consistency. The final
admission command additionally reopens the clean committed source, every
repository-role candidate manifest and OCI archive, the current Desktop
candidate manifest and archive, original-byte descriptor payloads, and
Docker container/image inspect receipts:

From the clean E checkout on this macOS/arm64 host, build once with the
fixed offline recipe into a mode-0700 private directory, then run that exact
binary (not `go run`):

```bash
p6_go="$(mise where go@1.26.8)/bin/go"
env -i HOME="$HOME" PATH=/usr/bin:/bin \
  GOCACHE="$HOME/Library/Caches/go-build" GOMODCACHE="$HOME/go/pkg/mod" \
  GOENV=off GOWORK=off GOFLAGS= GOEXPERIMENT= CGO_ENABLED=0 \
  GOOS=darwin GOARCH=arm64 GOARM64=v8.0 \
  GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off \
  "$p6_go" build -mod=readonly -trimpath -buildvcs=false -ldflags=-buildid= \
  -o /absolute/private/verifier ./cmd/verify-product-phase6-slice6-evidence
/absolute/private/verifier \
  -manifest /absolute/private/bundle/manifest.json \
  -bundle-root /absolute/private/bundle \
  -runtime-source-root /absolute/clean/runtime-source \
  -evidence-source-root /absolute/clean/evidence-tool-source \
  -role-candidate-dir /absolute/private/role-candidates \
  -desktop-candidate /absolute/private/desktop-candidate.json
```

Version 3 accepts only finite typed `repository_role` and
`desktop_candidate` artifact projections. Their distinct build inputs stay
in their own checked manifests; a candidate digest string alone is not
admission. Browser sandbox retains its exact historical signed publication
and selected platform manifest, not a generic registry substitute. The
descriptor proof is a domain-separated hash over original OCI documents;
`descriptor_receipts[].receipt_digest` is instead SHA-256 of the exact
retained canonical payload file. The run-envelope SHA-256 is separate again.
The v3 receipt index uses only raw file content hashes for `RawDigest`:
container/external inspect and descriptor payload, network inspect, process
command observation, component process/socket/session observation, external
TLS/reachability/PostgreSQL probe, scenario result and cleanup inventory.
Profile/config, source, candidate archive/manifest and semantic descriptor
proof digests are pre-existing authorities or derived proofs, not raw receipt
hashes. Older v1/v2 diagnostic formats are not upgraded by renaming them.
The narrow current admission path requires each local candidate's original
build revision C to equal the declared runtime baseline R; a different
R requires all local candidates from that newly frozen R, unless a separately
reviewed exact target-equivalence path is implemented. A
`compatible=true` declaration alone is never proof. The gate/verifier
source E is independently checked against `EvidenceRevision` and
`EvidenceTreeDigest`, so a later documentation or evidence-tool commit does
not relabel an old candidate or force a build when R and its inputs are
unchanged. Each source root must be a clean checkout of its named revision.
The clean-source unit test proves source identity separation only; real
candidate/archive admission and actual gate execution from E remain separate
checks.
The final CLI independently rebuilds its own command from the clean E
checkout with the same pinned Go 1.26.8/offline recipe and compares the
actual executing file byte for byte; build VCS metadata is not relied upon
on this host. This is same-host reproducibility, not a signature or proof of
unique historical origin. Pointing an unrelated executable at a clean E
checkout fails admission. A trusted gate remains responsible for command
launch and all observations.

Even a passing complete offline admission does not prove that a trusted harness
executed the commands. Only the still-missing full live gate, its auditable
capture, and exact cleanup may admit Slice 6; never paste older component
receipts into a new run.

The `phase6slice6gate` capacity precheck is a stage-entry operating guard,
not a storage quota or acceptance scenario. It separately measures the
physical host volume and Docker backing filesystem; Docker Desktop's large
virtual free count cannot replace the host reading. The current draft
topology estimate reserves 1 GiB host-local peak, 1 GiB Docker peak,
10 GiB bounded-duration runtime growth, 1 GiB stop-delay growth,
0.5 GiB cleanup/evidence writing, 8 GiB shared-host spare and 4 GiB Docker
spare. Thus it requires more than 21.5 GiB host and 16 GiB Docker free at
entry, not merely a 4 GiB stop floor. Already-retained candidate files are
inventory, not charged again against free bytes. Database WAL/temp/rewrites,
Vault, Valkey, recording, writable layers and logs all contribute to the
runtime estimate; only actual tmpfs/log-rotation settings are hard limits.
The running gate must sample ahead of its next write burst, stop producers
before the stop-delay reserve is consumed, then use a separate bounded
context to clean only its run-labeled resources. A passing small capacity
probe does not substitute for continuous monitoring or the full gate.

The live harness must use the one-run receipt recorder, not hand-assemble a
success JSON document. It creates a new mode-0700 bundle directory, writes
each bounded raw receipt and companion envelope once with mode 0600 and
fsync, rejects duplicate/cross-run keys, and refuses finalization unless the
manifest's complete runtime digest set is present. Finalization independently
reopens the bundle before returning. The recorder is a capture aid; the
caller still has to perform and observe every real probe and keep bootstrap
secrets out of retained bytes.

The following formal Slice 5 campaign is historical: reproduce it only from
the two pinned original revisions and their original inputs. Do not run its
v1 Desktop private request against the current v2-only candidate command,
rewrite its evidence, or present a current checkout's result as Slice 5
requalification. The formal Slice 5 campaign uses one clean runtime commit
and a separate evidence-tool commit. Build the Desktop candidate from the
runtime commit, then make only the closed evidence-test change accepted by
the Phase 6 repository binder. Both real gates must bind those same two revisions:

```bash
profiles/desktop/image/build-phase6-candidate.sh \
  linux/arm64/v8 /absolute/private/path/desktop-phase6-slice5-candidate.json \
  /absolute/private/path/workload-accounts.json

SANDBOX_RUNTIME_VAULT_TRANSIT_INTEGRATION=1 \
SANDBOX_RUNTIME_DESKTOP_CANDIDATE_MANIFEST=/absolute/private/path/desktop-phase6-slice5-candidate.json \
SANDBOX_RUNTIME_PHASE6_SLICE5_TRANSIT_EVIDENCE=/absolute/private/path/product-phase6-slice5-transit.json \
  go test -race -tags=integration -count=1 \
  -run '^TestVaultTransitRecordingStoreIntegration$' -v \
  ./product/adapter/recording/kms

SANDBOX_RUNTIME_PHASE6_SLICE5_GATE=1 \
SANDBOX_RUNTIME_DESKTOP_CANDIDATE_MANIFEST=/absolute/private/path/desktop-phase6-slice5-candidate.json \
SANDBOX_RUNTIME_PHASE6_SLICE5_TRANSIT_EVIDENCE=/absolute/private/path/product-phase6-slice5-transit.json \
SANDBOX_RUNTIME_PHASE6_SLICE5_EVIDENCE=/absolute/private/path/product-phase6-slice5-evidence.json \
  go test -race -tags=phase6slicegate -count=1 \
  -run '^TestPhase6Slice5ReleaseGate$' -v ./productphase6gate

go run ./cmd/verify-product-phase6-slice5-evidence \
  -source-root "$PWD" \
  -manifest /absolute/private/path/product-phase6-slice5-evidence.json
```

Do not advance the slice counter from either sub-gate alone. After the strict
aggregate verifier passes, archive the byte-identical manifest under
`docs/audits/` in a documentation-only closure commit. From that clean commit,
generate the closure record without editing source:

```bash
go run ./cmd/verify-product-phase6-slice5-evidence \
  -mode closure \
  -source-root "$PWD" \
  -manifest "$PWD/docs/audits/product-phase-6-slice-5-evidence.json" \
  -artifact-path docs/audits/product-phase-6-slice-5-evidence.json \
  -closure-artifact-path docs/audits/product-phase-6-slice-5-closure.json \
  > /absolute/private/path/product-phase6-slice5-closure.json
```

Add that exact closure record once in a second documentation-only commit.
After later slice source work begins, verify the historical claim only with:

```bash
go run ./cmd/verify-product-phase6-slice5-evidence \
  -mode retained \
  -slice product-v1-phase-6-slice-5 \
  -source-root "$PWD" \
  -manifest "$PWD/docs/audits/product-phase-6-slice-5-evidence.json" \
  -closure-record "$PWD/docs/audits/product-phase-6-slice-5-closure.json"
```

The retained result must state `current_head_covered=false`; it preserves the
historical Slice 5 claim and never qualifies successor source.

For the current Desktop v2 checkpoint, run the new protocol/Provider tests
and the composed Product PostgreSQL/WebRTC race test against a disposable
PostgreSQL DSN. These are regression checks, not a Slice 6 evidence manifest:

```bash
go test -race -shuffle=on -count=1 \
  ./internal/desktophandoffv2 ./provider/desktop/gateway ./product/adapter/gateway

SANDBOX_RUNTIME_PRODUCT_POSTGRES_URL='postgres://.../postgres?sslmode=disable' \
  go test -race -tags=integration -shuffle=on -count=1 \
  -run '^TestIntegrationComposedDesktopProductFaultSecurityAndCleanup$' \
  ./product/adapter/postgres
```

The current Slice 6 v2 process gate must have its own identity and evidence,
reuse only neutral orchestration/cleanup utilities, and prove a client-decoded
real Docker frame, media/input/recording, failure matrix and exact cleanup.

For the Browser action-ingress v2 checkpoint, run the closed DTO, Gateway
projection/resolver, ingress admission ordering and Provider client tests:

```bash
go test -race -shuffle=on -count=1 \
  ./internal/browseringress ./internal/browserhandoffv2 \
  ./gateway/cdpfence ./product/adapter/gateway ./provider/browser/gateway

SANDBOX_RUNTIME_PRODUCT_POSTGRES_URL='postgres://.../postgres?sslmode=disable' \
  go test -tags=integration -count=1 \
  -run '^TestIntegrationBrowserSlotAndSessionDispatchIsolation$' \
  ./product/adapter/postgres
```

The PostgreSQL test exercises the committed Browser binding and drift
rejection. It does not provision Redis or prove the independent ingress
process. The raw capacity claim in the Gateway→ingress Open must never be
written to ordinary logs, errors or evidence; production uses separate live
TLS/CRL clients and no direct Gateway→Browser Provider route.

The accepted Slice 5 archive binds runtime revision
`c189330c5ed0aa52c60b6b85c5cd9c6b59fbef10`, evidence-tool revision
`39fd1025f6fa838325aced711d8a024a9ce5d1b6` and manifest digest
`sha256:e6a6fdcc299c721e1fa2c48009d98a6ca4c52d59318c507af8b68fd8596e840c`.
Only retained mode may be used after successor source work begins; it does not
qualify the current `HEAD`.

## Go and API rules

- accept `context.Context` on blocking or external operations and preserve
  cancellation and deadlines;
- wrap errors with operation context and map them to stable public codes only at
  the transport boundary;
- reject unknown JSON fields, multiple JSON values, oversized bodies, invalid
  identifiers, and unsafe defaults;
- return caller-safe snapshots from repositories and services;
- protect shared state explicitly and test races and cancellation paths;
- use injected clocks, ID generators, engines, and repositories where
  deterministic fault tests need them.

Never expose container IDs, host paths, daemon errors, raw endpoints, secrets,
or credentials through a stable API. Production configuration must fail closed
when authentication, persistence, image pinning, or transport safety is absent.

## Provider Contract discipline

The repository-owned MIT Contract under `contract/` defines wire behavior and
caller obligations through its locked Provider Calling Standard, OpenAPI, JSON
Schemas, semantic rules, fixtures, and Conformance Suite. Update
`compatibility/sandbox-runtime/contract.lock.json` only as a reviewed protocol
change, then update DTOs, mappings, fixtures, tests, and documentation together.
Do not claim compatibility with an external Contract or add consumer-specific
wire behavior.

For v1, compatibility requires the exact Contract revision/tree and selected
capability/runtime profile; the `/v1` path alone is insufficient. Contract
lock verification proves only the identity of consumed inputs. Unit
tests prove components. Conformance, multi-controller reliability, security,
deployment, and production readiness remain separate evidence tiers.

## Protected admission trust discipline

Treat one protected Provider listener as one caller trust domain. Enabled
startup must require one exact issuer with no default, alias, or fallback; one
Provider-instance audience; the immutable locally advertised Provider
revision; the admitted URI SAN identities; and 1..32 frozen verification keys.
Do not select issuer, audience, revision, identity allowlist, or key bundle from
the bearer or Admission Context. The bearer and Admission Context must each
match the Provider-local audience and revision rather than merely agree with
one another.

Key rotation is configuration plus restart, not dynamic discovery. Add old and
new public keys under distinct `kid` values, restart, move the caller to the new
key, wait for all accepted old-key tokens to expire, remove the old key, and
restart again. Do not add remote JWKS refresh, an implicit key, or a second
issuer to the listener without a separate design for key-ID, URI-SAN, replay,
fencing, and policy namespaces.

Tests for this boundary must cover exact generic issuer success, issuer
substitution as authentication failure, Provider-local audience/revision
rejection as authorization failure before mutation reservation, invalid startup
configuration, and overlapping rotation keys. Passing these component and
same-repository reference tests does not establish interoperability with an
independently implemented external caller. The repository-local
calling-standard Contract, projection, configuration, conformance, E2E lock,
and reference gates pass; multi-issuer, multi-tenant, HA, deployment,
independent-caller qualification, and production gates remain separate.

## Composition and advertisement discipline

Provider lifecycle, exec, terminal/Gateway, artifact/usage, and capability
advertisement are separate readiness boundaries. Development exec composition
requires the Provider Docker lifecycle runtime and its own durable file ledger;
it must not reuse local `/instances` persistence. Production continues to
reject the development Provider lifecycle and exec adapters.

Keep startup advertisement empty until the complete P2.5h dependency graph and
its named gates pass. A composed route, a Contract projection, a local Suite
mapping, and CI are distinct evidence and none substitutes for the independent
P2.5i reference-caller E2E gate. That same-repository reference gate is itself
distinct from independently implemented external-caller interoperability.

## Terminal and Gateway discipline

A terminal runtime must be independently reattachable after Provider restart;
do not present a retained in-memory stream, one-shot Docker exec attach, or a
replacement shell as reconnect evidence. Persist provider-neutral allocation
receipts and opaque `ref:session:*` references separately from adapter-private
backend identity. Reconstruct a fresh dial operation through the resolver on
every Gateway connect or reconnect; never persist a Go closure.

The P2.5f1 Docker development adapter uses an in-sandbox PTY broker and keeps
its container, broker-exec, and Unix-socket identity in adapter-private state.
Its integration test builds the broker into the test sandbox's writable
`/workspace`; that is test deployment evidence only. A real deployment must
ship the broker at a fixed read-only image path before the adapter can be
considered for production configuration.

Gateway user and tenant authorization, revocation policy, and audit sinks are
caller-owned ports. Enabled composition must require them explicitly and fail
closed when any is absent. Do not add a static or allow-all authorizer. The
current Provider Contract does not authorize resize or explicit close-session
mutations, so either feature requires a coordinated protocol decision before
implementation.

## Change and review discipline

The explicit Linux `integration` tests in
`internal/controlstorage/dedicated_backend_integration_test.go` and
`tools/control-storage-backend/main_linux_integration_test.go` require a
separately authorized, exact-owned loop7 fixture. They are not an automatic
Docker setup or permission to allocate shared-VM devices. The positive Store
admission test must remain a failure when actual mount/source checks fail;
raw persistence, noexec, physical ENOSPC and mounted-detach refusal are separate
diagnostics. See the [held backend plan](plan/product-v1-phase-6-control-storage-backend.md)
for actual results, cleanup ordering and open composition requirements. The
2026-10-11 binaries used mise Go1.26.8 and restricted Linux/arm64 Docker, without
installing or globally activating a host toolchain. Linux execution was non-race;
the required all-package race suite runs separately on Darwin.

Keep changes scoped to one delivery slice and state its non-goals. New behavior
requires success, rejection, cancellation, and recovery tests proportional to
its failure modes. Changes to ownership, public protocol, reliability semantics,
or security boundaries require an ADR and coordinated compatibility review.


### Held Control source-access operator review

Use mise Go1.26.8 or the locked Docker toolchain. The read-only tool
`go run ./tools/control-source-review -intent` reads a canonical independent
source-intent from stdin; omit `-intent` to review the complete canonical
Profile after sealing. Output is `held-not-a-permit`. It does not provision,
connect to Docker, open Store/ledger or enable provider v3. Never reuse its
output as runtime authority or edit old seals/labels to adopt the new mode.

Explicit `CONTROL_PROFILE_FIXTURE`, `CONTROL_PROFILE_METADATA`,
`CONTROL_PROFILE_INSPECT` and `CONTROL_PROFILE_REAL` opt-ins are private test
fixtures, not operator admission. The full-shape running fixture proves only
Control-only staging. Permission-negative containers remain stopped, and a
same-daemon create-only positive must first prove the configured predicate.
Full topology must separately establish allowed Provider/TLS/CA peers and
private input readiness. See the [mode and evidence boundary](plan/product-v1-phase-6-control-storage-backend.md#2026-10-11-reviewed-complete-profile-source-access-declaration).


### Held offline Control source-candidate review (2026-10-25)

Use `tools/control-source-review -artifact` to verify private ARM64
trust-v4 materials before composing the complete Profile. Pass canonical
JSON matching `ControlArtifactInput` with absolute paths and independent
pins for the clean source revision and tree, public key, archive size and
digest, OCI index, selected manifest, config, sorted blob set and three
executable digests. The repository selects the base manifest, Go version,
build targets and compiler flags. The verifier reopens the original key,
archive and base documents, checks the BuildKit archive and independently
rebuilds all three ELF files under the existing 90-second supervision
boundary. Its output records held byte correspondence. The complete
Profile mode and live execution use their own verified inputs and gates.

Use `tools/control-source-review -v2-control-images` to review the
Control image and the shared image for the two dedicated TLS agents
together. Its canonical input has a `control` object matching
`ControlArtifactInput` and a `dedicated_tls` object matching
`DedicatedTLSArtifactInput`. The TLS object pins its own archive and two
ELFs. The verifier reopens both images and derives the three fixed
deployment bindings using the same source, platform, toolchain and base.
The full Profile freeze still requires the Scanner image and must
reopen the underlying originals.

`tools/control-source-review -candidate` consumes canonical JSON containing
exactly `source_root`, `profile`, `public_key`, `archive`, `base_manifest`
and `base_config` absolute paths. The independent base originals must match
the repository-owned manifest and config descriptor for the selected platform.
Use the Alpine 3.23.8 manifest pinned in `Dockerfile.control-arm64` for
trust-v4 ARM64 and the manifest pinned in `Dockerfile` for AMD64. The tool
checks these pins against the same owned candidate snapshot and Profile and binds
the base descriptor/layer/DiffID prefix before executable comparison.
Use physical clean committed source. For the current trust-v4 ARM64 recipe,
run `mise exec go@1.27.5 --` so that the candidate build, source rebuild and
OCI config label use the same pin. The AMD64 recipe uses Go 1.26.8. Replay
earlier ARM64 evidence with its recorded source revision and toolchain.
Original public inputs must be outside that source, owned by the current user,
mode0600 with one link in private mode0700 physical parent directories. Supply the original
32-byte public key, never a private signing key or a digest-only substitute.

Run this mode under the independently reviewed hard90-second owned-process
supervisor, including complete pre/post input checks and result publication.
The CLI context alone cannot interrupt every filesystem/OCI syscall. Keep the
existing tool/cache origin controls: closed compilation settings do not
establish independent tool or production operator authority. Rebuilds force
network/authentication off and GOMAXPROCS=2/-p=2; those are concurrency settings,
not an enforced host-wide CPU quota. The parent development harness has its
own explicitly configured module proxy.

The fixed current Control target binds one independent pin and the same-source
role/loader/probe to the selected OCI. It uses a private archive snapshot capped
at64MiB, original FD/path identity and full-byte checks. A512MiB filesystem-free
space precheck is only a pressure hint, not a reservation or quota guarantee;
copy/sync/close/build errors and oversized outputs reject. Compiler diagnostics
are bounded to64KiB per stream.

The24-field result, including base manifest/config and correspondence digests, is `held-not-a-permit`, `offline-byte-correspondence-only`
and `operator_key_origin=not-verified`. It is not a Manifest, ImageSupply source
proof, production key approval or Store/signing permit. Ordinary candidate APIs
still refuse Control/Scanner. Keep all public originals, test source/OCI and
results outside Git. The explicit synthetic component fixture is not the
current project image or a completed supply/runtime gate.


### Held Control bootstrap/process evidence (2026-10-12)

See [the exact bootstrap and observation boundary](plan/product-v1-phase-6-control-operator-bootstrap.md).
The new local-role target `provider-docker-control-bootstrap-v1` uses the fixed
FD loader and Go1.26.8. Normal builds have no operator pin and cannot bootstrap.
Do not source that pin from the Profile or startup envelope. A dirty local
fixture image is never a clean candidate or release input.

The Linux `tools/control-process-observe` operator tool accepts only a selected
Profile deployment and `role`/`loader` stage. Its binary must be independently
bound to the observed image; production packaging is not implemented. Never
install a probe by adding arbitrary writable mounts/permissions to a role.
Bracket an explicit operator exec with full container ID, image and Docker
PID/StartedAt, exact environment and mount observations. Its output is held
private evidence; it does not admit a service or replace the full graph gate.


### Versioned held Control process delivery (2026-10-12)

The [v2 delivery design](plan/product-v1-phase-6-control-process-delivery.md)
supersedes only the earlier missing pin/probe and reply-transport component.
Use mise Go1.26.8 or Docker. The new local-role build target
`provider-docker-control-delivery-v2` takes an independently approved private
mode0600 public-key file as its third argument, and still refuses dirty source.
It alone packages the fixed probe; older targets and TLS private-key FDs retain
their protocols. Do not pass an operator private signing key to the build.

`go run ./tools/control-delivery-sign <private-input.json> <new-transcript.json>`
uses the closed `controloperator.Input` schema and an explicitly controlled local
Unix Docker endpoint. It checks and starts one already-created held container,
observes actual loader and role, then signs with a host-only test/operator key.
Its receipt cannot authorize Store or service startup. Retain failed transcripts,
which are explicitly `status=failed`, and reclaim only the exact owned resources.
Keep all inputs, keys, OCI archives and transcripts outside Git.

The opt-in tagged test is `go test -tags=integration -race -shuffle=on -count=1
-run '^TestControlDeliveryDocker$' ./internal/controloperator`, with
`CONTROL_DELIVERY_REAL_INPUT` and `CONTROL_DELIVERY_REAL_OUTPUT` naming a fresh
owned container's private files. `CONTROL_DELIVERY_INPUT` and
`CONTROL_DELIVERY_INSPECT` enable retained real-observation negative projections;
they never upgrade fixture output to a production permit.


The [held source-observation target](plan/product-v1-phase-6-control-source-observation.md)
uses the same independently pinned public-key build argument and fixed probe,
with target `provider-docker-control-source-v3`. It requires the complete
canonical source Profile and exact volumes, read-only devices/socket, isolated
networks, no daemon log driver and fixed runtime resource defaults. Use an
explicit fresh private operator run; the old process-only startup, signature
and receipt cannot stand in for source evidence. Source and root identity is
read-only component evidence; actual Store and consumer service admission stay
closed. Local key generation is not independent production key approval.

The [trust-v4 prerequisite](plan/product-v1-phase-6-control-trust-observation.md)
uses only two exact CA directory mounts and retained `bundle.pem` descriptors.
Do not rewrite historical file-layout profiles or populate their empty volumes
and call them TLS evidence. Use a new run and explicit v4 bootstrap/startup,
config-v6 tuple and held trust signature scope. Actual negatives must distinguish
pre-start mount rejection from signed physical drift; a test-only signer for
physical negatives is not the independently observing operator positive.
Linux reader tests must actually execute under Docker in addition to macOS
race tests. Keep private evidence outside Git and reclaim only exact run-owned
resources after all commands finish.


### Held Provider / Control TLS peer fixture

The [bounded peer component](plan/product-v1-phase-6-provider-tls-peer.md) uses
`TestHeldPeerTLSFixture` only to generate a full field-validated private fixture
and canonical original-byte pins. `TestHeldPeerAgentProcess` and
`TestHeldPeerProcess` require explicit private config paths and execute only
under the Linux integration build. A Linux test binary is built with mise
Go1.26.8 (`GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c -tags=integration
./internal/phase6tls`) and run as the exact Profile identities in Docker.
The fixtures contain diagnostic issuer keys and must stay outside Git in a
private directory. Never use their hashes as operator approval or the test
process entry points as a production startup bypass.

Keep peer state failures separate from initial readiness failures. Active
cases must establish the real connection before mutation, prove closure within
10 seconds and show a fresh client's refusal. Record the actual refusal stage;
CA loss may terminate the server, while an invalid CA prevents the new client
from reaching TCP. Preserve failed fixture setup and wrapper assertions rather
than counting them as gate success. Ordinary full race/vet, applicable Linux
integration execution and both Contract locks remain required; no timeout or
public admission hold is relaxed for this fixture.

### Vault two-issuer source component

The [Vault continuation](plan/product-v1-phase-6-vault-two-issuer.md) adds an
integration-tagged, explicitly opted-in VaultClient component. A complete
archive and existing Docker image at the locked index/platform are necessary
but do not replace the required signature, provenance and vulnerability gates.
Resolve those gates before setting the opt-in; a default skipped test is not
real service evidence. Use mise Go1.26.8 and Docker, keeping archive, logs and
optional public issuer output outside Git. The output file must not exist.

After the independent supply decision, use the existing locked-toolchain
environment with the three documented environment variables and run
`go test -race -shuffle=on -count=1 -tags=integration -run
'^TestVaultTwoIssuerSourceBindingIntegration$' -v ./internal/workloadpki`.
Preserve the unchanged test/wrapper bounds. Do not enable unrelated older
Vault tests as a substitute: they have different scope and inputs. This test
does not authorize public Profile admission or production command startup.
It checks exact run-owned cleanup; missing volume inventory is explicitly
unproven, not a successful cleanup receipt. Never persist raw Docker inspect
or Vault diagnostics containing the temporary dev token.


### Bounded race diagnosis and Vault candidate changes

The [race diagnosis](plan/product-v1-phase-6-race-budget-diagnosis.md) records
a complete 503.355-second pass with the existing `-p=6` package bound and
unchanged600-second runner. Preserve full race/shuffle/count1, all validation
and meaningful characterization tests; do not cache authorization verdicts
or rerun the full suite merely to obtain a green result. Before/after allocation
profiles are diagnostic samples, not substitutes for the complete gate.

The [Vault supply proposal](plan/product-v1-phase-6-vault-supply-remediation.md)
requires exact candidate-specific code/test identities after independent supply
review. The current two-issuer test hardcodes the historical index and arm64
manifest; replacing its archive environment variable does not select a new
candidate. Preserve historical locks and receipts. No candidate may execute
before signature/provenance and fresh whole-image vulnerability gates pass.
The separately confirmed Vault diagnostic Go1.26.9/x/net v0.60.0 exception is
limited to private input preparation, build and scan. Ordinary repository
work remains Go1.26.8; supply authority and runtime admission remain separate.

The [builder admission checkpoint](plan/product-v1-phase-6-vault-builder-admission.md)
records completed987/987 Go material checks and a restored exact Node OCI chain,
but rejects that builder on4 CRITICAL/65 HIGH findings and unverified image
signature/source authority. Do not execute it to repair its packages. A new
candidate requires independent admission before dependency/source execution.
The held plan retains offline frozen pnpm with compatible optional dependencies
enabled and scripts disabled, exact generator writes, direct locked CLIs and
full Ember output in http/web_ui. Frozen archives alone do not prove a working
pnpm store or generator dependency graph. Keep run-owned Docker cleanup and the
existing600-second limits; no tool activation or global installation is needed.

The [selected-builder and offline recipe record](plan/product-v1-phase-6-vault-builder-selection.md)
adds a private, signed apko carrier and verified pnpm10.34.7 tool. Mount the
fixed Node22.23.3 over the builtin Node26 path and invoke exact tools directly;
no global activation or automatic package-manager switch. Registry and Git
transport mappings differ and must preserve original IDs, integrity and graph.
Material-complete scans currently report8 HIGH for enumer and51 HIGH/4 CRITICAL
for UI registry dependencies; do not execute their full build or count a small
offline store probe as supply acceptance. Preserve failed observations and use
new run IDs/locks for reviewed observer corrections. Existing600-second bounds,
source/Contract locks and production admission requirements stay in force.


## 2026-10-13 generator repair execution boundary

The [new private generator checkpoint](plan/product-v1-phase-6-vault-dependency-remediation.md)
uses unchanged enumer code/tests with separately derived go.mod/sum, verified
12-module materials and an independently reviewed OpenPGP non-import scope.
Actual original tests and the Linux ELF build pass in bounded offline Docker;
full output scan coverage and exact resource cleanup pass. Source copies now
share the existing executable tmpfs with test outputs to preserve atomic rename;
files remain0644, directories0700, and the original EXDEV failure is retained.
Ordinary repository Go1.26.8 and old locks stay fixed; private Vault tools use
only the already approved mise/Docker inputs. The full UI's unfixed braces HIGH
and Ember5.8 support problem remain blockers. Next bind the fixed15 generator
outputs and a separately reviewed supported UI graph; do not execute historical
install-tools or silently replace this derived generator with the old version.

## 2026-10-13 Vault generation diagnostic boundary

The [source-bound generator record](plan/product-v1-phase-6-vault-generator-output.md)
fixes15 commands across10 CE packages. Preserve the distinct host full-CE,
enterprise-tagged and Docker outcomes; an explicit-package dry-run cannot
replace a failed full-root command. Retain all compiler Error/DepsErrors/
Incomplete checks before generation and require byte-identical immediate and
final15 outputs, plus unchanged non-target source. The original sources and
all execution inputs remain fully hashed with exact file/directory modes.
Only private mise/Docker inputs are used; no global environment change occurs.
The original450/560/600-second limits and storage/network/privilege boundaries
stay fixed. The root inventory's16 HIGH and the full UI blockers remain open;
successful diagnostics would not admit a Vault candidate or service.

The later v4 run passes OCI import but still fails the10-package60-second
dry-run. Its full input postcheck completes, unlike earlier interrupted runs.
The v5 same-limit SIGQUIT attempt returns no stack. The later v6 async observer
captures17637 untruncated stack bytes after a scheduled55-second SIGQUIT; this
is an active diagnostic failure, not a natural60-second timeout. It observes
module-index directory traversal at one instant, without establishing the whole
delay or a unique cause. Keep its55/59/60-second accounting, per-stream1MiB caps
and source-preservation evidence immutable; it ran no export/enumer. Any new
indexing or cache proposal requires independent review of the exact new inputs,
original time/resource boundaries, command set and real export/output checks.
The heartbeat has been deleted; do not restore it during manual continuation.

The independently reviewed fixed-Go1.26.9 `goindex=0` diagnostic passes the
original10-package dry-run with all15 exact directives, then fails real export
writes with ENOSPC. `go list -e` exit0 is not success: retain and reject all
Error/DepsErrors/Incomplete rows before any generator. Post-failure metadata
matches the exact2637 package/module/selected compile-file/Imports identities;
that cannot replace clean actual exports or15 generated outputs. The final
free-space sample occurs after compiler cleanup, not at the failed allocation.
Memory reaches the existing2GiB limit without an OOM kill. Review measured
scratch/cache needs and a bounded layout before further execution; do not
increase the1GiB /work, time or memory limits, reuse unknown cache or reinterpret
the private undocumented index switch as a production-gate change.


The later bounded v8 sampling establishes `/work` byte exhaustion with ample
inodes and retained temporary/cache archives. A reviewed DWARF-off v9 candidate
still fails, with475 direct ENOSPC and one compiler signal-killed error;
cgroup oom2/oom_kill1 and Docker OOMKilled=true are mandatory failure evidence.
Never equate observer completion, `-e` exit0 or matching metadata with clean
real exports. Both new attempts preserve full inputs, old target bytes and
exact cleanup; no enumer runs. Before another attempt, independently review a
same-run staged-cache design for both memory and storage. All warm-up stages
and final export must share one300-second compiler deadline within390 seconds;
per-stage deadline resets are forbidden. Final2637 real Export checks and15
immediate/final byte comparisons remain mandatory. Cache capacity and largest
package memory are unproved; no new stage recipe or additional compiler/memory
flag is approved for execution. Keep the cancelled automation off.

The2026-10-14 continuation implements only a three-stage diagnostic probe and
host decoder, preserving the shared300/390-second limits and fixed quotas.
Independent review and29 Node/9 Python host fixtures cover closure/Export errors,
OOM increments, natural temporary cleanup, shared deadline and partial-output
rejection. They are not Go compilation or Docker results. The fresh official
DB data has been recovered; candidate scans and actual Node22.23.3 signed
release/complete vulnerability coverage remain open. Keep v10 execution held
until those supply requirements and the concrete controller are independently
reviewed. Full2637 exports and15 original output bytes remain mandatory for the
separate full generation goal. See the latest generator-output plan; automation
stays deleted.

## 2026-10-14 Node tool supply hold

The [Node static supply checkpoint](plan/product-v1-phase-6-vault-generator-output.md#2026-10-14-node-tool-static-supply-checkpoint)
closes source/archive/ELF byte checks and124 verifier source-map correspondences.
Its9-package verifier scan recognizes all packages with zero findings, but the
current registry-signature gate fails on argon2id1.0.1's expired key. Neither
OpenPGP nor Node22.23.3 is loaded. Node release verification, complete embedded
and dynamic library coverage remain unresolved. Independent review records an
OpenSSL HIGH version hit; absent a proved exclusion, the zero-HIGH gate remains
blocked. No compiler/container/enumer runs;15 outputs
and ENOSPC/OOM repair remain unverified. Existing quotas/deadlines, Go1.26.8 and
old locks stay fixed; automation stays deleted. Phase6 remains5/15, Slice6 step2
ongoing, step3 incomplete and step4 not started. Private evidence:
`node-tool-supply-20261014-0207`.

## 2026-10-14 alternative tool supply checks

The [alternative-candidate checkpoint](plan/product-v1-phase-6-vault-generator-output.md#2026-10-14-node-and-verifier-alternative-candidates)
reuses exact immutable signature evidence and performs fresh supply scans.
The fixed carrier's75-package APK scan has zero findings, but the separate
installed-JS scan recognizes163/163 packages and reports one HIGH in npm's
http-cache-semantics4.2.0. The complete carrier is rejected; a disputed advisory
or network-none usage is not a gate waiver. Node26's embedded coverage also
remains open, and it is not an approved replacement for UI Node22.
The gpg2.4.9-r12 raw package and embedded recipe are saved as unverified inputs;
gpgconf transfer hits25s. Signatures, dependencies, source/patch review and scans
remain prerequisites. Existing mise tools and read-only Docker queries were used;
no candidate/container/compiler ran, no global tools were installed, and no quota
or timeout changed. Automation stays deleted. Evidence:
`node-tool-alternatives-20261014-0253`; Phase6 remains5/15, Slice6 step2 ongoing.

## 2026-10-14 signed Node and GPG chain checkpoint

The [new vendor-candidate checkpoint](plan/product-v1-phase-6-vault-generator-output.md#2026-10-14-vendor-signed-node-and-gpg-chain-checks)
verifies eight new signature/attestation checks for each fixed Node and wolfi-base
index/native pair. Node's complete28-APK scan has zero findings, but its161-package
installed-JS scan reports the same http-cache-semantics4.2.0 HIGH and rejects the
candidate. Embedded Node coverage remains open. wolfi-base has five missing layers
after a measured TLS handshake timeout; its full scan and APK-verifier execution
are unperformed. Gpgconf and five libraries are retained as unverified raw APKs;
npth also hits the TLS connection limit, leaving it and four unattempted packages
missing. Index/APK signatures and the complete GPG chain remain open. Original
failures and all old candidates/locks are retained; no candidate/container/compiler
runs. Existing mise tools, quotas/deadlines and deleted automation remain unchanged.
Only documentation changes; prior matching Go/race/vet/Contract evidence is reused,
not rerun. Evidence: `node-minimal-gpg-chain-20261014-0343`. Phase6 remains5/15;
Slice6 steps1/2/3/4 remain historical bounded E / ongoing / incomplete / not started.

## 2026-10-14 native APK verifier and GPG source checkpoint

The [APK/GPG supply checkpoint](plan/product-v1-phase-6-vault-generator-output.md#2026-10-14-native-apk-index-verification-and-gpg-source-gaps)
restores the five missing wolfi layers and five GPG raw packages, verifies full
19-package signed-assembly correspondence and fresh19/19 coverage with zero
findings, then passes a narrowly admitted native APKINDEX diagnostic: original
signature succeeds and wrong-key/modified-index cases both return BAD signature.
Isolation,97-input before/after checks and precise container/image cleanup pass;
the two previous runtime failures and all raw warnings remain retained.
The12 unsigned APK additions have signed-index/control/data hash correspondence,
not individual APK signatures. A static31-package proposal records overlaps,
three unresolved RPATH objects and other unimplemented installation/loader
semantics. Five original GPG patches are missing; exact publisher commit/recipe
anonymous queries return404. Neither static completion nor source references
admit GPG. Complete fresh proposed-package/source coverage remains open.
The previous Node HIGH rejection is unchanged; no GPG/Node/compiler runs.
Existing mise/Docker, quotas/deadlines and old candidates/locks are preserved;
automation remains deleted. Only documentation changes in Git; matching earlier
Go/race/vet/Contract evidence is reused, not rerun. Evidence:
`gpg-supply-tls-recovery-20261014-0442`. Phase6 remains5/15. Slice6 steps1/2/3/4
remain historical bounded E / ongoing / incomplete / not started;15 outputs and
ENOSPC/OOM repair are still unverified.

## 2026-10-14 GPG replacement-material checkpoint

The [replacement-material checkpoint](plan/product-v1-phase-6-vault-generator-output.md#2026-10-14-gpg-replacement-materials-and-renewed-host-pressure)
retains Alpine edge gpg2.5.22-r0 and its same-commit official mirror APKBUILD.
Static12-source/SHA512 declaration pairing passes; source originals, trusted
key, actual signatures, index and full dependency/ELF/scan/carrier admission
remain open. The signature member is not a verification result. Public Wolfi
gpg2.4.9-r11 matches the historical CGR index but its exact source is not yet
obtained or verified; its execution-candidate route stops. gpgv is not used to
bypass
expiration/revocation policy. No GPG/Node/container/compiler runs. Host pressure
returns (saved load252.39); a single fast Docker ping does not prove readiness.
Next review exact authority/material collection, then close full supply before
actual policy tests. Existing mise/Docker, limits, old evidence/locks and deleted
automation remain unchanged. Only six repository documents change; no new
Go/race/vet/Contract scan or runtime result is claimed. Evidence:
`gpg-verifier-candidate-20261014-0704`. Phase6 remains5/15; Slice6 steps1/2/3/4
remain historical bounded E / ongoing / incomplete / not started, with15 outputs
and ENOSPC/OOM repair still unverified.

## 2026-10-14 Alpine GPG key/source/data checkpoint

The [new limited checkpoint](plan/product-v1-phase-6-vault-generator-output.md#2026-10-14-alpine-gpg-key-source-and-signature-data-checkpoint)
binds the exact official publisher key through same-record pages/fixed recipe,
restores12 source originals matching SHA512 declarations, and passes9 crypto
process plus2 datahash cases with existing Apple-signed OS OpenSSL via mise Python.
Original APK/index match, wrong-key/tamper cases reject, full inputs/tool remain
unchanged. These are data diagnostics; native apk, complete dependency/source/
ELF/helper/scans, carrier admission and GPG/Node runtime remain open. No source
signature or reproduced build is claimed. CPU load improves in one sample, but
the Docker socket is absent and three API calls fail; no container/compiler runs.
Next review index-bound dependency materials and complete fresh scans, then real
native/carrier gates when the same daemon is ready. No global installation,
quota/deadline relaxation, old input/lock mutation, commit/push or automation
occurs. Only six documents change; previous matching Go evidence is retained,
with no new race/vet/Contract claim. Evidence: `gpg-alpine-authority-20261014-0848`.
Phase6 remains5/15; Slice6 steps1/2/3/4 remain historical bounded E / ongoing /
incomplete / not started.15 outputs and ENOSPC/OOM repair remain unverified.

## 2026-10-14 Alpine GPG dependency materials and proposal prescan

The [limited checkpoint](plan/product-v1-phase-6-vault-generator-output.md#2026-10-14-alpine-gpg-dependency-materials-and-proposal-prescan)
restores the37 fixed-index proposed APK originals and passes their limited
signature/control/data correspondence (36 new OS crypto checks plus exact old
GPG evidence reuse). A full37-package/source/PURL metadata prescan reports zero
findings with the unchanged fresh DB. This is a proposal prescan, not actual
installed/full-image/embedded coverage or GPG/Node execution admission. Static
ELF audit visits133 regular files/55 ELF and152 edges, retaining one SQLite
RUNPATH as unresolved; installation/trigger/helper effects and mtab's runtime
mount remain open. The existing Docker context still names the missing same
socket; no container/candidate/compiler executes. Original transfer and v3
parser failures are preserved. Existing mise/Docker, quotas/deadlines, old
candidates/locks and deleted automation remain unchanged. Evidence:
`gpg-alpine-closure-20261014-1006`. Phase6 remains5/15, Slice6 step2 ongoing;
15 outputs,2637 exports and ENOSPC/OOM repair remain unverified.
Only six handoff documents change; all2148 Go files retain earlier matching
race/vet/Contract evidence, without new Go or formal runtime acceptance claims.
Slice6 steps1/2/3/4 remain historical bounded E / ongoing / final topology and
original16 scenarios incomplete / post-acceptance handoff not started.

## 2026-10-15 Docker restored native admission still held

The [bounded follow-up](plan/product-v1-phase-6-vault-generator-output.md#2026-10-15-docker-restored-native-admission-still-held)
confirms the existing desktop-linux Docker daemon has returned: five interval
samples retain the same daemon/platform/version, with all15 ping/version/info
calls successful in13.14–34.17ms. Host load/CPU improve, but continuing swap
activity prevents accepting stable whole-host readiness. The previous DB
expired at2026-10-15T01:19:20Z; a reviewed new official metadata request fails
at the unchanged10second TLS connection bound. No DB layer/import/new scan or
native APK/install/GPG/container/compiler execution occurs. Original failures
are preserved without further retry, alternate source or relaxed limits. Independent
review also identifies an unresolved installation path under RO root/noexec
work/tmp: skipping scripts or adding an executable writable root is not
acceptance. Existing mise/Docker, old locks/candidates and deleted automation
remain unchanged. Evidence: `gpg-native-readiness-20261015-093139`. Phase6
remains5/15, Slice6 step2 ongoing;15 outputs and ENOSPC/OOM remain unverified.
Only six handoff documents change. All2148 Go files retain earlier matching
race/vet/Contract evidence; no new Go gates are run for this read-only/data
checkpoint. Slice6 steps1/2/3/4 remain historical bounded E / ongoing / final
topology and original16 scenarios incomplete / post-acceptance handoff not started.

## 2026-10-15 fresh vulnerability DB and scans with native execution held

Fresh official DB import and both new scans pass:37/37 Alpine proposal records and19/19 exact signed Wolfi carrier packages, including source/PURL coverage, with zero findings. These are supply data results; proposal metadata is not installed/full GPG/Node coverage. Host swap remains active and the final CPU sample fails at its unchanged5second bound; native APK execution stays held. Installation/helper execution has no newly admitted path and requires separate concrete independent review. See [the complete checkpoint](plan/product-v1-phase-6-vault-generator-output.md#2026-10-15-fresh-vulnerability-db-and-scans-with-native-execution-held); private evidence is `gpg-db-native-20261015-094855`.

Only six handoff documents change. Existing mise/Docker, Go1.26.8/old locks/candidates, quotas/deadlines and deleted automation remain unchanged. No Go test, container, candidate, compiler, commit or push occurs in this continuation. Phase6 remains5/15. Slice6 steps1/2/3/4 remain historical bounded E / step2 ongoing / final topology and original16 scenarios incomplete / post-acceptance handoff not started.15 outputs,2637 exports and ENOSPC/OOM repair remain unverified.

## 2026-10-15 interval readiness recheck keeps native APK held

Three independently reviewed interval samples confirm the same daemon and27 bounded calls pass, but continuing large swap deltas keep native APK unadmitted. The original v2 DB remains fresh, and prior37/19 raw reports match and are reused without new scans. No container/image/candidate executes, and installation/GPG helpers retain their separate review boundary. See [the measured checkpoint](plan/product-v1-phase-6-vault-generator-output.md#2026-10-15-interval-readiness-recheck-keeps-native-apk-held), private `gpg-native-recheck-20261015-102127`. Existing mise/Docker, quotas/deadlines and deleted automation stay unchanged. Only six handoff documents change;2148 Go files retain prior matching evidence without a new Go test claim. Phase6 remains5/15; Slice6 steps1/2/3/4 remain historical bounded E / ongoing / incomplete / not started.
